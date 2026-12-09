"""
DUEL x ARTEX Phase 1 benchmark: Sigma Defender x models x seeds on episodes,
validated by engine/rule_validator.py, evaluated with Chainsaw, summarised
with bootstrap CIs into output/benchmarks/artex/.

PowerShell example:
    python scripts\\run_artex_benchmark.py --manifest data\\episodes\\manifest.json `
        --models mistral llama3.1 --seeds 1 2 3 --split test `
        --chainsaw-mapping C:\\tools\\chainsaw\\mappings\\sigma-event-logs-all.yml

Leakage rule: each step's events and the benign set are split once by a seeded
hash of event_id into fit (prompt, validator gate, hardening) and eval (scoring)
halves; see engine/episodes/splits.py. Steps with one event are not scored.

--diagnostic-eval also scores final rules that failed only the dynamic gate and
writes them to output/benchmarks/artex/diag_<timestamp>/ (gitignored). Those
numbers never enter the headline results file.

--backend in_process uses the validator's built-in Sigma subset matcher instead
of Chainsaw (for smoke tests); results record which backend produced them.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from engine.episodes.adapters import get_adapter  # noqa: E402
from engine.episodes.schema import Episode, Step  # noqa: E402
from engine.episodes.sigma_defender import SigmaAttempt, SigmaDefender  # noqa: E402
from engine.episodes.splits import Holdout, holdout_episode, split_episodes  # noqa: E402
from engine.eval.metrics import RunRecord, write_diagnostic, write_results  # noqa: E402
from engine.rule_validator import GateConfig, validate_sigma  # noqa: E402


GATE_FLAGS = frozenset({"gate_low_recall", "gate_high_fp", "gate_no_benign"})


def structurally_ok(flags) -> bool:
    """True when the only validator failures are dynamic-gate flags."""
    return bool(flags) and set(flags) <= GATE_FLAGS


def _score(att: SigmaAttempt, ep: Episode, h: Holdout, backend: str, evaluator,
           gate: GateConfig | None = None) -> dict:
    """Score one rule on the held-out (eval) events of its step only."""
    held = h.eval_steps.get(att.step_index, ())
    if not held:
        return {"eval_status": "no_holdout",
                "reasons": ["step has fewer than 2 events: nothing held out for scoring"]}
    step = ep.steps[att.step_index]
    if backend == "in_process":
        v = validate_sigma(att.rule_yaml, positives=[e.flat() for e in held],
                           benign=[e.flat() for e in h.eval_benign],
                           gate=gate or GateConfig(min_positives=0))
        if v.positives_total is None:
            return {"eval_status": "not_compiled", "reasons": list(v.reasons)}
        return {"eval_status": "evaluated",
                "detection_rate": (v.positives_matched or 0) / max(1, v.positives_total),
                "step_detected": (v.positives_matched or 0) > 0,
                "benign_fp_rate": v.benign_fp_rate,
                "eval_events": len(held), "eval_benign": len(h.eval_benign)}
    single = Episode(ep.episode_id, ep.source,
                     (Step(0, step.technique_id, step.source_ts, held, step.evtx_path),),
                     h.eval_benign, ep.benign_evtx_paths, ep.metadata)
    ignore = list(h.fit.steps[att.step_index].events) + list(h.fit.benign)
    res = evaluator(att.rule_yaml, single, ignore)
    if res.status != "evaluated":
        return {"eval_status": res.status, "reasons": res.reasons}
    return {"eval_status": "evaluated", "detection_rate": res.detection_rate,
            "step_detected": bool(res.per_step and res.per_step[0]["detected"]),
            "benign_fp_rate": res.benign_fp_rate,
            "eval_events": len(held), "eval_benign": res.benign_total,
            "benign_hits": res.benign_hits, "chainsaw_version": res.chainsaw_version,
            "mapping_sha256": res.mapping_sha256, "unmapped_hits": res.unmapped_hits,
            "ignored_fit_hits": res.ignored_hits}


def _record(att: SigmaAttempt, ep: Episode, h: Holdout, is_final: bool, backend: str,
            evaluator) -> RunRecord:
    rec = RunRecord(model=att.model, seed=att.seed, platform=att.platform,
                    episode_id=ep.episode_id, step_index=att.step_index,
                    technique_id=att.technique_id, round=att.round_num, is_final=is_final,
                    passed_validator=att.verdict.passed, flags=sorted(att.verdict.flags),
                    backend="none", reasons=list(att.verdict.reasons),
                    rule_yaml=att.rule_yaml, raw_reply=att.raw_reply,
                    attempt=att.attempt, prompt_variant=att.prompt_variant)
    if is_final and not h.eval_steps.get(att.step_index):
        rec.extra = {"eval_status": "no_holdout"}
    if not (is_final and att.verdict.passed):
        return rec
    sc = _score(att, ep, h, backend, evaluator)
    if sc["eval_status"] != "evaluated":
        rec.extra = sc
        return rec
    rec.backend = backend
    rec.detection_rate = sc.pop("detection_rate")
    rec.step_detected = sc.pop("step_detected")
    rec.benign_fp_rate = sc.pop("benign_fp_rate")
    rec.extra = sc
    return rec


def _diag_record(att: SigmaAttempt, ep: Episode, h: Holdout, backend: str, evaluator) -> dict:
    sc = _score(att, ep, h, backend, evaluator)
    return {"model": att.model, "seed": att.seed, "platform": att.platform,
            "episode_id": ep.episode_id, "step_index": att.step_index,
            "technique_id": att.technique_id, "round": att.round_num, "attempt": att.attempt,
            "prompt_variant": att.prompt_variant, "gate_flags": sorted(att.verdict.flags),
            "gate_reasons": list(att.verdict.reasons), "backend": backend,
            "rule_yaml": att.rule_yaml, **sc}


def run_benchmark(episodes: list[Episode], models: list[str], seeds: list[int], rounds: int,
                  backend: str, defender_factory: Callable[[str, int], SigmaDefender],
                  evaluator=None, holdout_frac: float = 0.5, holdout_seed: int = 42,
                  diagnostic: list | None = None) -> list[RunRecord]:
    """The Defender and its gate see only the fit side of each episode; rules are scored
    only on held-out events (engine/episodes/splits.py: holdout_episode).

    If `diagnostic` is a list, final rules that failed only the dynamic gate are also
    scored and appended to it as plain dicts. They never become RunRecords, so they
    never reach the headline summary."""
    records: list[RunRecord] = []
    holdouts = {ep.episode_id: holdout_episode(ep, holdout_frac, holdout_seed) for ep in episodes}
    for model in models:
        for seed in seeds:
            d = defender_factory(model, seed)
            for ep in episodes:
                h = holdouts[ep.episode_id]
                attempts = d.run_episode(h.fit, rounds)
                last = {a.step_index: i for i, a in enumerate(attempts)}
                for i, att in enumerate(attempts):
                    final = last[att.step_index] == i
                    records.append(_record(att, ep, h, final, backend, evaluator))
                    if (diagnostic is not None and final
                            and structurally_ok(att.verdict.flags)):
                        diagnostic.append(_diag_record(att, ep, h, backend, evaluator))
    return records


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    p.add_argument("--manifest", required=True, type=Path)
    p.add_argument("--adapter", default="evtx_json")
    p.add_argument("--models", nargs="+", default=["mistral"])
    p.add_argument("--seeds", nargs="+", type=int, default=[42])
    p.add_argument("--platform", choices=["ollama", "groq"], default="ollama")
    p.add_argument("--rounds", type=int, default=2)
    p.add_argument("--split", choices=["all", "train", "test"], default="test")
    p.add_argument("--test-frac", type=float, default=0.2)
    p.add_argument("--split-seed", type=int, default=42)
    p.add_argument("--backend", choices=["chainsaw", "in_process"], default="chainsaw")
    p.add_argument("--chainsaw", default=None, help="path to chainsaw binary (or CHAINSAW_PATH)")
    p.add_argument("--chainsaw-mapping", default=None, help="mapping yml (or CHAINSAW_MAPPING)")
    p.add_argument("--cluster", choices=["record", "seed"], default="record")
    p.add_argument("--untrusted-notice", action="store_true")
    p.add_argument("--prompt-variant", choices=["baseline", "fewshot"], default="baseline",
                   help="baseline = original prompt; fewshot adds examples and forbidden syntax")
    p.add_argument("--repair", action="store_true",
                   help="on parse failure, feed validator reasons back once (first try kept)")
    p.add_argument("--holdout-frac", type=float, default=0.5,
                   help="fraction of each step's events (and of benign) held out for scoring")
    p.add_argument("--holdout-seed", type=int, default=42)
    p.add_argument("--diagnostic-eval", action="store_true",
                   help="also score gate-failed rules into a separate diag_* folder")
    p.add_argument("--out", type=Path, default=None)
    args = p.parse_args(argv)

    episodes = list(get_adapter(args.adapter).load(args.manifest))
    if args.split != "all":
        train, test = split_episodes(episodes, args.test_frac, args.split_seed)
        episodes = test if args.split == "test" else train

    evaluator = None
    if args.backend == "chainsaw":
        from engine.eval.sigma_eval import evaluate_rule, find_chainsaw, find_mapping
        exe, mapping = find_chainsaw(args.chainsaw), find_mapping(args.chainsaw_mapping)
        evaluator = lambda rule, ep, ignore: evaluate_rule(  # noqa: E731
            rule, ep, binary=exe, mapping=str(mapping), ignore_events=ignore)

    diag: list | None = [] if args.diagnostic_eval else None
    records = run_benchmark(
        episodes, args.models, args.seeds, args.rounds, args.backend,
        lambda m, s: SigmaDefender(m, s, args.platform, untrusted_notice=args.untrusted_notice,
                                   prompt_variant=args.prompt_variant, repair=args.repair),
        evaluator, holdout_frac=args.holdout_frac, holdout_seed=args.holdout_seed,
        diagnostic=diag)
    meta = {"manifest": args.manifest.name, "split": args.split, "test_frac": args.test_frac,
            "split_seed": args.split_seed, "episodes": [e.episode_id for e in episodes],
            "models": args.models, "seeds": args.seeds, "rounds": args.rounds,
            "backend": args.backend, "untrusted_notice": args.untrusted_notice,
            "prompt_variant": args.prompt_variant, "repair": args.repair,
            "holdout": {"frac": args.holdout_frac, "seed": args.holdout_seed,
                        "rule": "seeded sha256 of event_id; gate sees fit, scoring sees eval"}}
    kw = {"cluster": None if args.cluster == "record" else "seed"}
    path = write_results(records, meta, **({"out_dir": args.out} if args.out else {}), **kw)
    print(f"Wrote {path}")
    if diag is not None:
        dpath = write_diagnostic(diag, meta, out_dir=path.parent)
        print(f"Wrote diagnostic (not headline) {dpath}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
