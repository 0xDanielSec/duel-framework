"""Tests for engine/eval/metrics.py and scripts/run_artex_benchmark.py (no network)."""

import json
from pathlib import Path

import pytest

from engine.episodes.adapters import get_adapter
from engine.episodes.sigma_defender import SigmaDefender
from engine.eval.metrics import RunRecord, bootstrap_ci, summarize, write_results
from scripts.run_artex_benchmark import run_benchmark

FIX = Path(__file__).parent / "fixtures" / "episodes"


def _r(model="m", seed=1, final=True, passed=True, flags=(), det=1.0, fp=0.0, step=True):
    return RunRecord(model=model, seed=seed, platform="ollama", episode_id="e", step_index=0,
                     technique_id="T1059", round=1, is_final=final, passed_validator=passed,
                     flags=list(flags), backend="in_process", detection_rate=det,
                     step_detected=step, benign_fp_rate=fp)


def test_bootstrap_basic_and_deterministic():
    vals = [0, 1] * 50
    a, b = bootstrap_ci(vals), bootstrap_ci(vals)
    assert a == b and a["mean"] == 0.5
    assert a["ci_low"] < 0.5 < a["ci_high"]
    assert bootstrap_ci([]) ["mean"] is None
    one = bootstrap_ci([0.3])
    assert one["ci_low"] == one["ci_high"] == 0.3 and "note" in one


def test_bootstrap_cluster_units():
    r = bootstrap_ci([1, 1, 0, 0], clusters=["a", "a", "b", "b"])
    assert r["units"] == 2 and r["n"] == 4


def test_summarize_definitions():
    recs = [
        _r(final=False, passed=False, flags=["always_false"], det=None, fp=None, step=None),
        _r(det=0.5, fp=0.1),
        _r(seed=2, passed=False, flags=["over_broad", "gate_high_fp"], det=None, fp=None, step=None),
        _r(model="n", det=1.0, fp=None),
    ]
    s = summarize(recs, n_resamples=200)
    m = s["m"]
    assert m["rules_total"] == 3 and m["final_rules"] == 2
    assert m["detection_rate"]["mean"] == pytest.approx(0.25)   # rejected final counts as 0
    assert m["false_positive_rate"]["mean"] == pytest.approx(0.1)
    assert m["degenerate_rule_rate"]["mean"] == pytest.approx(2 / 3)
    assert m["always_false_rate"]["mean"] == pytest.approx(1 / 3)
    assert s["n"]["false_positive_rate"]["n"] == 0
    assert s["n"]["false_positive_rate"]["note"] == "no benign data evaluated"


def test_write_results(tmp_path):
    p = write_results([_r(), _r(seed=2)], {"models": ["m"]}, out_dir=tmp_path, cluster="seed")
    doc = json.loads(p.read_text(encoding="utf-8"))
    assert doc["platform"] == "ollama" and doc["bootstrap"]["unit"] == "seed"
    assert "git_commit" in doc and len(doc["records"]) == 2


GOOD = ("title: t\nlogsource: {product: windows}\ndetection:\n"
        "  sel:\n    TargetImage|endswith: '\\\\lsass.exe'\n  condition: sel\n")
ALWAYS_FALSE = ("title: t\nlogsource: {product: windows}\ndetection:\n"
                "  sel: {EventID: 10}\n  condition: sel and not sel\n")


def test_run_benchmark_multi_model_seed_in_process():
    (ep,) = get_adapter("evtx_json").load(FIX / "manifest.json")

    def factory(model, seed):
        reply = GOOD if model == "good" else ALWAYS_FALSE
        return SigmaDefender(model, seed, llm=lambda msgs: reply)

    recs = run_benchmark([ep], ["good", "bad"], [1, 2], rounds=2,
                         backend="in_process", defender_factory=factory)
    s = summarize(recs, cluster="seed", n_resamples=200)
    assert s["bad"]["always_false_rate"]["mean"] == 1.0
    assert s["bad"]["detection_rate"]["mean"] == 0.0
    assert s["good"]["always_false_rate"]["mean"] == 0.0
    # step 0 (powershell) is missed by the lsass rule, step 1 fully detected
    assert s["good"]["step_detection_rate"]["mean"] == pytest.approx(0.5)
    assert s["good"]["false_positive_rate"]["mean"] == 0.0
    assert s["good"]["seeds"] == [1, 2]
