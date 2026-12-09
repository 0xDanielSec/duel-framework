"""
DUEL x ARTEX Phase 1 benchmark: Sigma Defender x models x seeds on episodes,
validated by engine/rule_validator.py, evaluated with Chainsaw, summarised
with bootstrap CIs into output/benchmarks/artex/.

PowerShell example:
    python scripts\\run_artex_benchmark.py --manifest data\\episodes\\manifest.json `
        --models mistral llama3.1 --seeds 1 2 3 --split test `
        --chainsaw-mapping C:\\tools\\chainsaw\\mappings\\sigma-event-logs-all.yml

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
from engine.episodes.schema import Episode  # noqa: E402
from engine.episodes.sigma_defender import SigmaAttempt, SigmaDefender  # noqa: E402
from engine.episodes.splits import split_episodes  # noqa: E402
from engine.eval.metrics import RunRecord, write_results  # noqa: E402


def _record(att: SigmaAttempt, ep: Episode, is_final: bool, backend: str, evaluator) -> RunRecord:
    rec = RunRecord(model=att.model, seed=att.seed, platform=att.platform,
                    episode_id=ep.episode_id, step_index=att.step_index,
                    technique_id=att.technique_id, round=att.round_num, is_final=is_final,
                    passed_validator=att.verdict.passed, flags=sorted(att.verdict.flags),
                    backend="none", reasons=list(att.verdict.reasons),
                    rule_yaml=att.rule_yaml, raw_reply=att.raw_reply,
                    attempt=att.attempt, prompt_variant=att.prompt_variant)
    if not (is_final and att.verdict.passed):
        return rec
    rec.backend = backend
    step = ep.steps[att.step_index]
    if backend == "in_process":
        v = att.verdict
        rec.detection_rate = (v.positives_matched or 0) / max(1, v.positives_total or 0)
        rec.step_detected = (v.positives_matched or 0) > 0
        rec.benign_fp_rate = v.benign_fp_rate
    else:
        single = Episode(ep.episode_id, ep.source, (step.__class__(
            0, step.technique_id, step.source_ts, step.events, step.evtx_path),),
            ep.benign, ep.benign_evtx_paths, ep.metadata)
        res = evaluator(att.rule_yaml, single, att.verdict)
        if res.status != "evaluated":
            rec.backend = "none"
            rec.extra = {"eval_status": res.status, "reasons": res.reasons}
            return rec
        rec.detection_rate = res.detection_rate
        rec.step_detected = bool(res.per_step and res.per_step[0]["detected"])
        rec.benign_fp_rate = res.benign_fp_rate
        rec.extra = {"chainsaw_version": res.chainsaw_version,
                     "mapping_sha256": res.mapping_sha256, "unmapped_hits": res.unmapped_hits}
    return rec


def run_benchmark(episodes: list[Episode], models: list[str], seeds: list[int], rounds: int,
                  backend: str, defender_factory: Callable[[str, int], SigmaDefender],
                  evaluator=None) -> list[RunRecord]:
    records: list[RunRecord] = []
    for model in models:
        for seed in seeds:
            d = defender_factory(model, seed)
            for ep in episodes:
                attempts = d.run_episode(ep, rounds)
                last = {a.step_index: i for i, a in enumerate(attempts)}
                for i, att in enumerate(attempts):
                    records.append(_record(att, ep, last[att.step_index] == i, backend, evaluator))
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
        evaluator = lambda rule, ep, v: evaluate_rule(  # noqa: E731
            rule, ep, binary=exe, mapping=str(mapping), verdict=v)

    records = run_benchmark(
        episodes, args.models, args.seeds, args.rounds, args.backend,
        lambda m, s: SigmaDefender(m, s, args.platform, untrusted_notice=args.untrusted_notice,
                                   prompt_variant=args.prompt_variant, repair=args.repair),
        evaluator)
    meta = {"manifest": args.manifest.name, "split": args.split, "test_frac": args.test_frac,
            "split_seed": args.split_seed, "episodes": [e.episode_id for e in episodes],
            "models": args.models, "seeds": args.seeds, "rounds": args.rounds,
            "backend": args.backend, "untrusted_notice": args.untrusted_notice,
            "prompt_variant": args.prompt_variant, "repair": args.repair}
    kw = {"cluster": None if args.cluster == "record" else "seed"}
    path = write_results(records, meta, **({"out_dir": args.out} if args.out else {}), **kw)
    print(f"Wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
