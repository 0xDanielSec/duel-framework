"""
Metrics for the DUEL x ARTEX lab, with percentile bootstrap confidence intervals.

Definitions (per model, pooled over seeds and episodes):
  detection_rate        mean fraction of attack events detected by the FINAL rule of
                        each step; a rule rejected by the validator detects nothing.
  step_detection_rate   mean fraction of steps with at least one detected event.
  false_positive_rate   mean benign hit rate of final, evaluated rules; None when no
                        benign data exists (never imputed).
  degenerate_rule_rate  fraction of ALL generated rules (every round) flagged
                        always_false / contradictory / empty / missing / over_broad.
  always_false_rate     fraction of ALL generated rules flagged always_false.

Bootstrap: resample units with replacement (default unit = one record; pass
cluster="seed" to resample whole seeds), 10 000 resamples, fixed RNG seed.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import numpy as np

DEFAULT_OUT = Path(__file__).resolve().parents[2] / "output" / "benchmarks" / "artex"


@dataclass
class RunRecord:
    model: str
    seed: int | None
    platform: str
    episode_id: str
    step_index: int
    technique_id: str
    round: int
    is_final: bool
    passed_validator: bool
    flags: list[str]
    backend: str                         # "chainsaw" | "in_process" | "none"
    detection_rate: float | None = None  # event-level, None if not evaluated
    step_detected: bool | None = None
    benign_fp_rate: float | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def degenerate(self) -> bool:
        return bool(set(self.flags) & {"always_false", "contradictory", "empty_predicate",
                                       "missing_predicate", "over_broad"})


def bootstrap_ci(values: list[float], clusters: list[Any] | None = None,
                 n_resamples: int = 10_000, alpha: float = 0.05,
                 seed: int = 12345) -> dict[str, Any]:
    vals = np.asarray(values, dtype=float)
    if vals.size == 0:
        return {"mean": None, "ci_low": None, "ci_high": None, "n": 0, "units": 0}
    mean = float(vals.mean())
    if clusters is None:
        groups = [np.array([v]) for v in vals]
    else:
        by: dict[Any, list[float]] = {}
        for v, c in zip(vals, clusters):
            by.setdefault(c, []).append(v)
        groups = [np.asarray(g) for _, g in sorted(by.items(), key=lambda kv: str(kv[0]))]
    k = len(groups)
    if k < 2:
        return {"mean": mean, "ci_low": mean, "ci_high": mean, "n": int(vals.size), "units": k,
                "note": "fewer than 2 resampling units; CI is degenerate"}
    rng = np.random.default_rng(seed)
    sums = np.array([g.sum() for g in groups])
    counts = np.array([g.size for g in groups])
    idx = rng.integers(0, k, size=(n_resamples, k))
    stats = sums[idx].sum(axis=1) / counts[idx].sum(axis=1)
    lo, hi = np.quantile(stats, [alpha / 2, 1 - alpha / 2])
    return {"mean": mean, "ci_low": float(lo), "ci_high": float(hi),
            "n": int(vals.size), "units": k}


def _metric(records: list[RunRecord], getter, cluster: str | None, **kw) -> dict[str, Any]:
    pairs = [(getter(r), r) for r in records]
    pairs = [(v, r) for v, r in pairs if v is not None]
    clusters = [getattr(r, cluster) for _, r in pairs] if cluster else None
    return bootstrap_ci([float(v) for v, _ in pairs], clusters, **kw)


def summarize(records: Iterable[RunRecord], cluster: str | None = None,
              n_resamples: int = 10_000, rng_seed: int = 12345) -> dict[str, Any]:
    records = list(records)
    kw = {"n_resamples": n_resamples, "seed": rng_seed}
    out: dict[str, Any] = {}
    for model in sorted({r.model for r in records}):
        rs = [r for r in records if r.model == model]
        finals = [r for r in rs if r.is_final]
        out[model] = {
            "seeds": sorted({r.seed for r in rs}, key=str),
            "platforms": sorted({r.platform for r in rs}),
            "backends": sorted({r.backend for r in rs}),
            "rules_total": len(rs),
            "final_rules": len(finals),
            "detection_rate": _metric(
                finals, lambda r: r.detection_rate if r.passed_validator else 0.0, cluster, **kw),
            "step_detection_rate": _metric(
                finals, lambda r: (1.0 if r.step_detected else 0.0) if r.passed_validator else 0.0,
                cluster, **kw),
            "false_positive_rate": _metric(
                [r for r in finals if r.passed_validator], lambda r: r.benign_fp_rate, cluster, **kw),
            "degenerate_rule_rate": _metric(rs, lambda r: float(r.degenerate), cluster, **kw),
            "always_false_rate": _metric(
                rs, lambda r: float("always_false" in r.flags), cluster, **kw),
        }
        if out[model]["false_positive_rate"]["n"] == 0:
            out[model]["false_positive_rate"]["note"] = "no benign data evaluated"
    return out


def git_commit() -> str | None:
    try:
        cp = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                            timeout=10, check=False, cwd=Path(__file__).resolve().parent)
        return cp.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def write_results(records: list[RunRecord], meta: dict[str, Any],
                  out_dir: Path = DEFAULT_OUT, cluster: str | None = None) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    platforms = sorted({r.platform for r in records})
    doc = {
        "kind": "artex_phase1_benchmark",
        "timestamp": ts,
        "git_commit": git_commit(),
        "platform": platforms[0] if len(platforms) == 1 else platforms,
        "bootstrap": {"unit": cluster or "record", "n_resamples": 10_000, "ci": 0.95},
        **meta,
        "summary": summarize(records, cluster=cluster),
        "records": [asdict(r) for r in records],
    }
    path = out_dir / f"artex_{ts}.json"
    path.write_text(json.dumps(doc, indent=2, default=str), encoding="utf-8")
    return path
