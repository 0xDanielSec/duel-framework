"""
ARTEX benchmark v1: cross-episode Sigma Defender runs (docs/artex_benchmark_design.md).

For each technique in the reviewed map, up to 5 source samples (one per capture day)
are chosen. The Defender sees one source sample (all of it is fit) plus a pre-filtered
fit-half benign subset for the in-process gate. Each final valid rule is scored by
Chainsaw on:
  * the source EVTX (fit hit rate, for the generalization gap);
  * every target sample of the same technique, under both independence rules
    (day = primary, computer_day = sensitivity);
  * the eval half of the Win10 benign logs (main) and Win7 logs (sensitivity).

Resumable: every attempt and every score is appended to <run-dir>/records.jsonl as soon
as it exists. On restart, completed (model, seed, technique, source, round, attempt) keys
are skipped. Every record carries the git commit; resuming under another commit, or with
another configuration, is refused. A dirty working tree is refused unless --allow-dirty.

PowerShell (pilot):
    python scripts\\run_artex_v1.py --run-dir output\\benchmarks\\artex\\v1_pilot `
        --models mistral:7b qwen2.5:14b llama3.1:8b qwen3:14b --seeds 1
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import yaml  # noqa: E402

from engine.episodes.schema import Episode, Event, Step  # noqa: E402
from engine.episodes.sigma_defender import SigmaAttempt, SigmaDefender  # noqa: E402
from engine.episodes.technique_map import (  # noqa: E402
    Sample, file_sha256, load_review, sample_episode, select_sources, targets)
from engine.eval.benign_index import BenignSet, gate_subset  # noqa: E402
from engine.eval.metrics import RunRecord, bootstrap_ci  # noqa: E402
from engine.eval.sigma_eval import (  # noqa: E402
    chainsaw_compat_problems, chainsaw_version, document_key, find_chainsaw, find_mapping,
    hit_documents, parse_chainsaw_json, sha256_file)
from engine.rule_validator import RuleVerdict, validate_sigma  # noqa: E402

DATA = ROOT / "data" / "public_evtx"
ATTACK = DATA / "evtx-attack-samples"
INDEX_DIR = DATA / "benign_index"
REVIEW_CSV = ROOT / "configs" / "artex" / "technique_map_review.csv"
LOGS = ("Security", "Microsoft-Windows-Sysmon%4Operational")
BENIGN_DIRS = {"win10": DATA / "evtx-baseline-win10", "win7": DATA / "evtx-baseline"}
RULES = ("day", "computer_day")


class ResumeRefused(RuntimeError):
    pass


# ── git / run metadata ──────────────────────────────────────────────────────

def git_state(root: Path = ROOT) -> tuple[str | None, bool]:
    try:
        head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                              cwd=root, timeout=10, check=False).stdout.strip() or None
        dirty = bool(subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                                    capture_output=True, text=True, cwd=root, timeout=10,
                                    check=False).stdout.strip())
        return head, dirty
    except (OSError, subprocess.SubprocessError):
        return None, True


def think_for(model: str) -> bool | None:
    """Thinking is OFF in the main grid for thinking-capable models (qwen3)."""
    return False if model.split(":")[0].startswith("qwen3") else None


def attempt_key(model: str, seed: int, technique: str, source: str, rnd: int | str,
                attempt: str) -> str:
    return f"{model}|{seed}|{technique}|{source}|{rnd}|{attempt}"


def open_run(run_dir: Path, meta: dict, commit: str | None) -> dict[str, dict]:
    """Create or resume a run. Returns completed records by key."""
    run_dir.mkdir(parents=True, exist_ok=True)
    meta_path = run_dir / "run_meta.json"
    if meta_path.exists():
        old = json.loads(meta_path.read_text(encoding="utf-8"))
        if old.get("git_commit") != commit:
            raise ResumeRefused(f"run was started at commit {old.get('git_commit')}, "
                                f"current commit is {commit}: refusing to mix code versions")
        if old.get("fingerprint") != meta["fingerprint"]:
            diff = sorted(k for k in set(old["fingerprint"]) | set(meta["fingerprint"])
                          if old["fingerprint"].get(k) != meta["fingerprint"].get(k))
            raise ResumeRefused(f"configuration differs from the run being resumed: {diff}")
    else:
        meta_path.write_text(json.dumps({**meta, "git_commit": commit}, indent=2), encoding="utf-8")
    done: dict[str, dict] = {}
    rec_path = run_dir / "records.jsonl"
    if rec_path.exists():
        for line in rec_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            if r.get("git_commit") != commit:
                raise ResumeRefused(f"records.jsonl holds a record from commit {r.get('git_commit')}")
            if r["kind"] in ("attempt", "score"):
                done[r["key"]] = r
    return done


def append(run_dir: Path, rec: dict) -> None:
    with open(run_dir / "records.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, default=str) + "\n")
        fh.flush()


# ── Chainsaw scoring ────────────────────────────────────────────────────────

Hunt = Callable[[str, list[str]], list[dict]]


def make_hunt(binary: str, mapping: str, runner=subprocess.run, timeout: int = 900) -> Hunt:
    def hunt(rule_yaml: str, files: list[str]) -> list[dict]:
        with tempfile.TemporaryDirectory(prefix="duel_v1_") as tmp:
            d = Path(tmp) / "rules"
            d.mkdir()
            (d / "rule.yml").write_text(rule_yaml, encoding="utf-8")
            cp = runner([binary, "hunt", *files, "-s", str(d), "--mapping", mapping,
                         "--json", "-q"], capture_output=True, text=True, timeout=timeout,
                        check=False)
        if cp.returncode != 0:
            tail = (cp.stderr or "").strip().splitlines()[-3:]
            raise RuntimeError(f"chainsaw exited {cp.returncode}: {' | '.join(tail)}")
        return [doc for det in parse_chainsaw_json(cp.stdout) for doc in hit_documents(det)]
    return hunt


def rule_event_ids(rule_yaml: str) -> set[str]:
    """EventID values named anywhere in the rule's detection block (empty if none)."""
    try:
        det = (yaml.safe_load(rule_yaml) or {}).get("detection") or {}
    except yaml.YAMLError:
        return set()
    out: set[str] = set()

    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                if str(k).split("|")[0] == "EventID":
                    out.update(str(i) for i in (v if isinstance(v, list) else [v]))
                else:
                    walk(v)
        elif isinstance(x, list):
            for i in x:
                walk(i)
    walk(det)
    return out


def _path_key(p: str) -> str:
    return str(Path(p).resolve()).lower()


def score_rule(rule_yaml: str, source: Sample, tgts: dict[str, list[Sample]],
               benign: dict[str, list[BenignSet]], hunt: Hunt, base: Path = ATTACK) -> dict:
    compat = chainsaw_compat_problems(rule_yaml)
    if compat:
        return {"eval_status": "chainsaw_incompatible", "reasons": compat}
    files = {source.file} | {t.file for ts in tgts.values() for t in ts}
    by_path = {_path_key(str(base / f)): f for f in files}
    hit_ids: dict[str, set[int]] = {f: set() for f in files}
    for doc in hunt(rule_yaml, [str(base / f) for f in sorted(files)]):
        f = by_path.get(_path_key(doc.get("path", "")))
        k = document_key(doc)
        if f is not None and k is not None:
            hit_ids[f].add(k[2])
    rate = {f: len(hit_ids[f]) / max(1, s.records)
            for f, s in [(source.file, source)] + [(t.file, t) for ts in tgts.values() for t in ts]}
    fit_rate = rate[source.file]
    out: dict[str, Any] = {"eval_status": "evaluated", "fit_hits": len(hit_ids[source.file]),
                           "fit_records": source.records, "fit_hit_rate": fit_rate,
                           "fit_detected": fit_rate > 0}
    for rule, ts in tgts.items():
        ev = [rate[t.file] for t in ts]
        sd = [1.0 if rate[t.file] > 0 else 0.0 for t in ts]
        held_e = sum(ev) / len(ev) if ev else None
        held_s = sum(sd) / len(sd) if sd else None
        out[rule] = {"targets": [t.file for t in ts],
                     "target_hits": {t.file: len(hit_ids[t.file]) for t in ts},
                     "heldout_event_rate": held_e, "heldout_sample_rate": held_s,
                     "gap_event": None if held_e is None else fit_rate - held_e,
                     "gap_sample": None if held_s is None else (1.0 if fit_rate > 0 else 0.0) - held_s}
    eids = rule_event_ids(rule_yaml)
    out["rule_event_ids"] = sorted(eids)
    for name, sets in benign.items():
        keys = set()
        for doc in hunt(rule_yaml, [str(s.evtx) for s in sets]):
            k = document_key(doc)
            if k is not None:
                keys.add(k)
        eval_hits = sum(1 for k in keys if sets[0].is_eval_key(k))
        denom = sum(s.eval_count() for s in sets)
        present = not eids or any(s.has_event_ids(eids) for s in sets)
        out[f"fp_{name}"] = {"eval_hits": eval_hits, "fit_hits_ignored": len(keys) - eval_hits,
                             "eval_records": denom, "rule_event_ids_in_baseline": present,
                             "fp_rate": (eval_hits / denom) if (present and denom) else None}
    return out


# ── main loop ──────────────────────────────────────────────────────────────

def rule_status(flags: list[str], passed: bool) -> str:
    return RunRecord("", None, "", "", 0, "", 0, False, passed, list(flags), "none").status


def _attempt_record(att: SigmaAttempt, key: str, source: Sample, commit: str | None,
                    think: bool | None) -> dict:
    return {"kind": "attempt", "key": key, "git_commit": commit, "model": att.model,
            "seed": att.seed, "platform": att.platform, "technique": source.technique,
            "source": source.file, "round": att.round_num, "attempt": att.attempt,
            "prompt_variant": att.prompt_variant, "think": think,
            "passed_validator": att.verdict.passed, "flags": sorted(att.verdict.flags),
            "status": rule_status(sorted(att.verdict.flags), att.verdict.passed),
            "reasons": list(att.verdict.reasons), "rule_yaml": att.rule_yaml,
            "raw_reply": att.raw_reply, "matched_positive_ids": att.verdict.matched_positive_ids,
            "gate_positives": [att.verdict.positives_matched, att.verdict.positives_total],
            "gate_benign": [att.verdict.benign_matched, att.verdict.benign_total]}


def _replay(rec: dict, d: SigmaDefender, step: Step, benign: list[Event]) -> SigmaAttempt:
    """Rebuild an attempt from its record; the verdict is recomputed (deterministic)."""
    v = validate_sigma(rec["rule_yaml"], positives=[e.flat() for e in step.events],
                       benign=[e.flat() for e in benign], gate=d.gate)
    return SigmaAttempt(step.technique_id, 0, rec["round"], rec["rule_yaml"], rec["raw_reply"], v,
                        "replayed", d.model, d.seed, rec["platform"], d.untrusted_notice,
                        attempt=rec["attempt"], prompt_variant=d.prompt_variant)


def run_source(d: SigmaDefender, source: Sample, ep: Episode, benign: list[Event], rounds: int,
               done: dict, emit: Callable[[dict], None], commit: str | None,
               think: bool | None) -> SigmaAttempt | None:
    step = ep.steps[0]
    prev: SigmaAttempt | None = None
    for r in range(1, rounds + 1):
        evaded = detected = None
        if prev is not None:
            hit = set(prev.verdict.matched_positive_ids)
            evaded = [e for e in step.events if e.event_id not in hit]
            if not evaded and prev.verdict.passed:
                break
            detected = [e for e in step.events if e.event_id in hit]
        msgs, kind = d.build_messages(step, r, prev.rule_yaml if prev else None, evaded, detected)
        k1 = attempt_key(d.model, d.seed, source.technique, source.file, r, "first_try")
        if k1 in done:
            first = _replay(done[k1], d, step, benign)
        else:
            first = d._attempt(step, benign, r, msgs, kind, evaded)
            rec = _attempt_record(first, k1, source, commit, think)
            emit(rec)
            done[k1] = rec
        last = first
        if d.needs_repair(first):
            k2 = attempt_key(d.model, d.seed, source.technique, source.file, r, "repair")
            if k2 in done:
                last = _replay(done[k2], d, step, benign)
            else:
                last = d.repair_attempt(step, benign, r, msgs, first, evaded)
                rec = _attempt_record(last, k2, source, commit, think)
                emit(rec)
                done[k2] = rec
        prev = last
    return prev


def run(args, *, hunt: Hunt, defender_factory: Callable[[str, int], SigmaDefender],
        commit: str | None, samples: list[Sample], benign_main: list[BenignSet],
        benign_all: dict[str, list[BenignSet]], log=print) -> Path:
    sources = select_sources(samples, args.max_sources, args.source_seed, "day")
    if args.limit_sources:
        sources = sources[: args.limit_sources]
    meta = {"kind": "artex_v1_run", "fingerprint": fingerprint(args, samples, benign_all),
            "sources": [s.file for s in sources]}
    done = open_run(args.run_dir, meta, commit)
    emit = lambda rec: append(args.run_dir, rec)  # noqa: E731
    gate_cache: dict[frozenset, list[Event]] = {}
    for model in args.models:
        think = think_for(model)
        for seed in args.seeds:
            d = defender_factory(model, seed)
            d.think = think
            for i, src in enumerate(sources, 1):
                sk = attempt_key(model, seed, src.technique, src.file, "final", "score")
                if sk in done:
                    continue
                t0 = time.time()
                try:
                    ep = sample_episode(src, args.attack_dir)
                    ce = frozenset(src.channel_eventids)
                    if ce not in gate_cache:
                        gate_cache[ce] = gate_subset(benign_main, set(ce), cap=args.gate_cap,
                                                     seed=args.source_seed)
                    final = run_source(d, src, ep, gate_cache[ce], args.rounds, done, emit,
                                       commit, think)
                    tg = {rule: targets(src, samples, rule) for rule in RULES}
                    rec = {"kind": "score", "key": sk, "git_commit": commit, "model": model,
                           "seed": seed, "technique": src.technique, "source": src.file,
                           "think": think, "final_round": final.round_num,
                           "final_attempt": final.attempt,
                           "final_status": rule_status(sorted(final.verdict.flags),
                                                       final.verdict.passed),
                           "final_flags": sorted(final.verdict.flags),
                           "gate_benign_records": len(gate_cache[ce])}
                    if final.verdict.passed:
                        rec.update(score_rule(final.rule_yaml, src, tg, benign_all, hunt,
                                              args.attack_dir))
                    else:
                        rec["eval_status"] = "not_valid"
                        rec.update({rule: {"targets": [t.file for t in ts]} for rule, ts in tg.items()})
                    emit(rec)
                    done[sk] = rec
                    log(f"[{model} s{seed} {i}/{len(sources)}] {src.technique} {src.file}: "
                        f"{rec['final_status']} {rec.get('eval_status')} ({time.time() - t0:.0f} s)")
                except Exception as exc:  # recorded, the run goes on; retried on resume
                    emit({"kind": "error", "key": sk, "git_commit": commit, "model": model,
                          "seed": seed, "technique": src.technique, "source": src.file,
                          "error": f"{type(exc).__name__}: {exc}",
                          "traceback": traceback.format_exc()[-2000:]})
                    log(f"[{model} s{seed} {i}/{len(sources)}] ERROR {src.file}: {exc}")
    path = write_summary(args.run_dir)
    log(f"Wrote {path}")
    return path


def fingerprint(args, samples: list[Sample], benign_all: dict[str, list[BenignSet]]) -> dict:
    return {"review_csv_sha256": file_sha256(args.review_csv),
            "min_confidence": args.min_confidence, "max_sources": args.max_sources,
            "source_seed": args.source_seed, "rounds": args.rounds,
            "prompt_variant": args.prompt_variant, "repair": args.repair,
            "gate_cap": args.gate_cap, "limit_sources": args.limit_sources,
            "attack_dir": str(args.attack_dir), "chainsaw": getattr(args, "chainsaw_info", None),
            "samples": len(samples),
            "benign": {n: [{"evtx": s.evtx.name, "sha256": s.index.get("evtx_sha256"),
                            "seed": s.seed, "frac": s.frac} for s in sets]
                       for n, sets in benign_all.items()}}


# ── summary ────────────────────────────────────────────────────────────────

STATUSES = ("valid", "parse_error", "unsupported", "degenerate", "invalid", "gate_failed")


def _ci(vals: list[float], clusters: list[str]) -> dict:
    return bootstrap_ci(vals, clusters, n_resamples=2000) if vals else {"mean": None, "n": 0}


def summarize_records(recs: list[dict]) -> dict:
    out: dict[str, Any] = {}
    latest_err = {r["key"]: r for r in recs if r["kind"] == "error"}
    scored = {r["key"] for r in recs if r["kind"] == "score"}
    for model in sorted({r["model"] for r in recs}):
        att = [r for r in recs if r["kind"] == "attempt" and r["model"] == model]
        sc = [r for r in recs if r["kind"] == "score" and r["model"] == model]
        ev = [r for r in sc if r.get("eval_status") == "evaluated"]
        m: dict[str, Any] = {
            "seeds": sorted({r["seed"] for r in att + sc}),
            "think": sorted({str(r.get("think")) for r in att}),
            "attempts": len(att),
            "attempt_status": {s: sum(r["status"] == s for r in att) for s in STATUSES},
            "first_try_status": {s: sum(r["status"] == s for r in att if r["attempt"] == "first_try")
                                 for s in STATUSES},
            "repairs": sum(r["attempt"] == "repair" for r in att),
            "flags": {f: sum(f in r["flags"] for r in att)
                      for f in sorted({f for r in att for f in r["flags"]})},
            "sources_scored": len(sc),
            "final_status": {s: sum(r["final_status"] == s for r in sc) for s in STATUSES},
            "eval_status": {s: sum(r.get("eval_status") == s for r in sc)
                            for s in sorted({r.get("eval_status") for r in sc})},
            "evaluated_rules": len(ev),
            "crashes_unresolved": sum(1 for k, r in latest_err.items()
                                      if r["model"] == model and k not in scored),
            "crashes_total": sum(1 for r in recs if r["kind"] == "error" and r["model"] == model),
        }
        for rule in RULES:
            rows = [r for r in ev if r[rule].get("heldout_sample_rate") is not None]
            cl = [r["technique"] for r in rows]
            m[f"heldout_sample_rate_{rule}"] = _ci([r[rule]["heldout_sample_rate"] for r in rows], cl)
            m[f"gap_sample_{rule}"] = _ci([r[rule]["gap_sample"] for r in rows], cl)
            m[f"gap_event_{rule}"] = _ci([r[rule]["gap_event"] for r in rows], cl)
            m[f"memorizing_rules_{rule}"] = sum(1 for r in rows if r["fit_hit_rate"] > 0
                                                and r[rule]["heldout_event_rate"] == 0)
        for b in ("win10", "win7"):
            rows = [r for r in ev if r.get(f"fp_{b}", {}).get("fp_rate") is not None]
            m[f"fp_{b}"] = _ci([r[f"fp_{b}"]["fp_rate"] for r in rows], [r["technique"] for r in rows])
            m[f"fp_{b}"]["n_a_rules"] = sum(1 for r in ev if r.get(f"fp_{b}", {}).get("fp_rate") is None)
        out[model] = m
    return out


def write_summary(run_dir: Path) -> Path:
    recs = [json.loads(line) for line in
            (run_dir / "records.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()] \
        if (run_dir / "records.jsonl").exists() else []
    meta = json.loads((run_dir / "run_meta.json").read_text(encoding="utf-8"))
    doc = {"kind": "artex_v1_summary", "git_commit": meta.get("git_commit"),
           "platform": "ollama", "bootstrap": {"unit": "technique", "n_resamples": 2000},
           "fingerprint": meta["fingerprint"], "summary": summarize_records(recs)}
    p = run_dir / "summary.json"
    p.write_text(json.dumps(doc, indent=2, default=str), encoding="utf-8")
    return p


def load_benign(names: list[str]) -> dict[str, list[BenignSet]]:
    out = {}
    for n in names:
        out[n] = [BenignSet.load(n, BENIGN_DIRS[n] / f"{log}.evtx",
                                 INDEX_DIR / n / f"{log}.index.json") for log in LOGS]
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="ARTEX benchmark v1 (cross-episode, resumable)")
    p.add_argument("--run-dir", type=Path, required=True)
    p.add_argument("--models", nargs="+", required=True)
    p.add_argument("--seeds", nargs="+", type=int, default=[1])
    p.add_argument("--rounds", type=int, default=2)
    p.add_argument("--prompt-variant", choices=["baseline", "fewshot"], default="fewshot")
    p.add_argument("--no-repair", dest="repair", action="store_false")
    p.add_argument("--review-csv", type=Path, default=REVIEW_CSV)
    p.add_argument("--attack-dir", type=Path, default=ATTACK)
    p.add_argument("--min-confidence", choices=["low", "medium", "high"], default="medium")
    p.add_argument("--max-sources", type=int, default=5)
    p.add_argument("--source-seed", type=int, default=42)
    p.add_argument("--gate-cap", type=int, default=50_000)
    p.add_argument("--limit-sources", type=int, default=0, help="debug: first N sources only")
    p.add_argument("--chainsaw", default=None)
    p.add_argument("--chainsaw-mapping", default=None)
    p.add_argument("--allow-dirty", action="store_true",
                   help="allow uncommitted changes to tracked files (recorded; not for real runs)")
    p.add_argument("--summarize-only", action="store_true")
    args = p.parse_args(argv)
    if args.summarize_only:
        print(f"Wrote {write_summary(args.run_dir)}")
        return 0
    commit, dirty = git_state()
    if dirty and not args.allow_dirty:
        print("refusing to run with uncommitted changes to tracked files (--allow-dirty to override)",
              file=sys.stderr)
        return 2
    if dirty:
        commit = f"{commit}+dirty"
    exe, mapping = find_chainsaw(args.chainsaw), str(find_mapping(args.chainsaw_mapping))
    args.chainsaw_info = {"version": chainsaw_version(exe), "mapping_sha256": sha256_file(Path(mapping))}
    benign_all = load_benign(["win10", "win7"])
    samples = load_review(args.review_csv, args.min_confidence)
    try:
        run(args, hunt=make_hunt(exe, mapping), commit=commit, samples=samples,
            benign_main=benign_all["win10"], benign_all=benign_all,
            defender_factory=lambda m, s: SigmaDefender(m, s, "ollama", prompt_variant=args.prompt_variant,
                                                        repair=args.repair))
    except ResumeRefused as exc:
        print(f"resume refused: {exc}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
