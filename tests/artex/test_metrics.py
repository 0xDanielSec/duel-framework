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
    # no "bad" rule reached evaluation: the rate is n/a, not 0.0
    assert s["bad"]["detection_rate"]["mean"] is None
    assert s["bad"]["detection_rate"]["evaluated_rules"] == 0
    assert s["good"]["always_false_rate"]["mean"] == 0.0
    # step 0 (powershell) is missed by the lsass rule, step 1 fully detected
    assert s["good"]["step_detection_rate"]["mean"] == pytest.approx(0.5)
    assert s["good"]["false_positive_rate"]["mean"] == 0.0
    assert s["good"]["seeds"] == [1, 2]


def _bad(flags, final=True, attempt="first_try", rnd=1, seed=1):
    r = _r(final=final, passed=False, flags=flags, det=None, fp=None, step=None, seed=seed)
    r.backend, r.attempt, r.round = "none", attempt, rnd
    return r


def test_rates_are_na_when_no_rule_was_evaluated():
    s = summarize([_bad(["parse_error"]), _bad(["missing_predicate", "over_broad"])],
                  n_resamples=50)["m"]
    for key in ("detection_rate", "step_detection_rate", "false_positive_rate"):
        assert s[key]["mean"] is None and s[key]["ci_low"] is None and s[key]["ci_high"] is None
        assert s[key]["reported_as"] == "n/a"
        assert s[key]["evaluated_rules"] == 0


def test_evaluated_rules_reported_next_to_rates():
    s = summarize([_r(det=0.5, fp=0.1), _bad(["parse_error"], seed=2)], n_resamples=50)["m"]
    assert s["detection_rate"]["evaluated_rules"] == 1
    assert s["detection_rate"]["mean"] == pytest.approx(0.25)
    assert s["false_positive_rate"]["evaluated_rules"] == 1


def test_parse_and_valid_rule_rates_with_first_try_and_after_repair():
    recs = [
        _bad(["parse_error"], final=False, attempt="first_try", rnd=1),
        _r(final=False, flags=[], det=1.0),          # repair of round 1, valid
        _bad(["parse_error"], final=True, attempt="first_try", rnd=2),
    ]
    recs[1].attempt, recs[1].round = "repair", 1
    s = summarize(recs, n_resamples=50)["m"]
    assert s["parse_rate"]["mean"] == pytest.approx(1 / 3)
    assert s["valid_rule_rate"]["mean"] == pytest.approx(1 / 3)
    assert s["first_try"]["parse_rate"]["mean"] == 0.0
    assert s["first_try"]["valid_rule_rate"]["mean"] == 0.0
    assert s["first_try"]["rules"] == 2
    assert s["after_repair"]["rules"] == 2           # one outcome per round
    assert s["after_repair"]["valid_rule_rate"]["mean"] == pytest.approx(0.5)
    assert s["repairs_attempted"] == 1
    assert s["status_counts"]["parse_error"] == 2 and s["status_counts"]["valid"] == 1


def test_run_record_keeps_reasons_and_rule_text(tmp_path):
    r = _bad(["parse_error"])
    r.reasons, r.rule_yaml, r.raw_reply = ["parse_error: x"], "title: t", "```yaml\ntitle: t\n```"
    doc = json.loads(write_results([r], {}, out_dir=tmp_path).read_text(encoding="utf-8"))
    rec = doc["records"][0]
    assert rec["reasons"] == ["parse_error: x"] and rec["rule_yaml"] == "title: t"
    assert rec["raw_reply"].startswith("```")


def test_benchmark_records_carry_validator_reasons_and_rule_text():
    ep = next(iter(get_adapter("evtx_json").load(FIX / "manifest.json")))
    reply = "```yaml\ntitle: t\nlogsource: {product: windows}\n```"
    recs = run_benchmark([ep], ["m"], [1], rounds=1, backend="in_process",
                         defender_factory=lambda m, s: SigmaDefender(m, s, llm=lambda _: reply))
    assert all(r.reasons and r.rule_yaml.startswith("title: t") and r.raw_reply == reply
               for r in recs)


def test_benchmark_records_attempt_and_prompt_variant_with_repair():
    ep = next(iter(get_adapter("evtx_json").load(FIX / "manifest.json")))
    bad = "title: t\nlogsource: {product: windows}\ndetection:\n  sel: {EventID: 1}\n  condition: EventID == 1\n"
    recs = run_benchmark([ep], ["m"], [1], rounds=1, backend="in_process",
                         defender_factory=lambda m, s: SigmaDefender(
                             m, s, llm=lambda _: bad, prompt_variant="fewshot", repair=True))
    assert {r.prompt_variant for r in recs} == {"fewshot"}
    assert [r.attempt for r in recs].count("repair") == len(ep.steps)
    s = summarize(recs, n_resamples=50)["m"]
    assert s["first_try"]["rules"] == s["after_repair"]["rules"] == len(ep.steps)
    assert s["repairs_attempted"] == len(ep.steps)
