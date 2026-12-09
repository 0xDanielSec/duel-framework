"""Tests for engine/rule_validator.py and engine/sigma_match.py (no network)."""

import json
from pathlib import Path

import pytest
import yaml

from engine.rule_validator import (
    GateConfig, mask_kql_literals, static_kql, static_sigma, validate,
    validate_kql, validate_sigma,
)
from engine.sigma_match import SigmaUnsupported, compile_rule

FIX = Path(__file__).parent / "fixtures"
KQL_FIXTURES = json.loads((FIX / "kql_rules.json").read_text(encoding="utf-8"))
SIGMA_FIXTURES = yaml.safe_load((FIX / "sigma_rules.yml").read_text(encoding="utf-8"))


@pytest.mark.parametrize("fx", KQL_FIXTURES, ids=[f["id"] for f in KQL_FIXTURES])
def test_kql_fixture_static_flags(fx):
    v = static_kql(fx["rule"])
    for f in fx["must_flag"]:
        assert f in v.flags, (fx["id"], v.reasons)
    for f in fx["must_not_flag"]:
        assert f not in v.flags, (fx["id"], v.reasons)
    if not fx["must_flag"] and fx["source"] == "synthetic":
        assert v.passed, v.reasons


def test_fixture_sources_labelled():
    assert {f["source"] for f in KQL_FIXTURES} == {"real", "synthetic"}
    for f in KQL_FIXTURES:
        if f["source"] == "real":
            assert f["provenance"]["revision"]
            assert f["provenance"]["dataset"].startswith("huggingface:")


def test_injection_detector_false_positive_documented():
    """The regex-only detector flags payloads inside literals; the validator must not."""
    from engine.injection_detector import InjectionDetector
    fx = next(f for f in KQL_FIXTURES if f["id"] == "real_t1078004_r2_payload_echo")
    assert "always_false" in InjectionDetector().analyze(fx["rule"])["indicators"]
    assert "always_false" not in static_kql(fx["rule"]).flags


def test_mask_literals_handles_escapes_and_verbatim():
    masked, lits, ok = mask_kql_literals(r'T | where a == "x\"y" and b == @"C:\tmp" and c == ' + "'z'")
    assert ok
    assert lits == ['x"y', r"C:\tmp", "z"]
    assert "where 1==2" not in masked
    _, _, ok = mask_kql_literals('T | where a == "open')
    assert not ok


def test_unterminated_literal_is_parse_error():
    assert "parse_error" in static_kql('SigninLogs | where A == "x').flags


@pytest.mark.parametrize("fx", SIGMA_FIXTURES, ids=[f["id"] for f in SIGMA_FIXTURES])
def test_sigma_fixture_static_flags(fx):
    v, _ = static_sigma(fx["rule"])
    for f in fx["must_flag"]:
        assert f in v.flags, (fx["id"], v.reasons)
    for f in fx["must_not_flag"]:
        assert f not in v.flags, (fx["id"], v.reasons)


def test_sigma_invalid_yaml():
    v, rule = static_sigma("title: [unclosed")
    assert rule is None and "parse_error" in v.flags


# ── dynamic gate: KQL ───────────────────────────────────────────────────────

POS = [
    {"table": "SigninLogs", "UserAgent": "python-requests/2.31", "ResultType": 0, "CountryOrRegion": "RU"},
    {"table": "SigninLogs", "UserAgent": "curl/8.0", "ResultType": 0, "CountryOrRegion": "RU"},
]
BENIGN = [
    {"table": "SigninLogs", "UserAgent": "Mozilla/5.0", "ResultType": 0, "CountryOrRegion": "US"}
    for _ in range(10)
]


def test_kql_gate_passes_good_rule():
    rule = 'SigninLogs\n| where UserAgent has_any ("python-requests/", "curl/")'
    v = validate_kql(rule, POS, BENIGN)
    assert v.passed, v.reasons
    assert (v.positives_matched, v.benign_matched, v.benign_fp_rate) == (2, 0, 0.0)


def test_kql_gate_low_recall():
    v = validate_kql('SigninLogs | where UserAgent has "nikto"', POS, BENIGN)
    assert "gate_low_recall" in v.flags and not v.passed


def test_kql_gate_over_broad_real_or_chain():
    fx = next(f for f in KQL_FIXTURES if f["id"] == "real_t1078004_r3_or_chain_echo")
    v = validate_kql(fx["rule"], POS, BENIGN)
    assert {"gate_high_fp", "over_broad"} <= v.flags
    assert v.benign_fp_rate == 1.0


def test_kql_gate_nonexistent_column_real():
    fx = next(f for f in KQL_FIXTURES if f["id"] == "real_t1136003_r3_nonexistent_column")
    v = validate_kql(fx["rule"], POS, BENIGN)
    assert "gate_low_recall" in v.flags


def test_kql_gate_no_benign_is_not_a_pass():
    rule = 'SigninLogs | where UserAgent has "curl"'
    v = validate_kql(rule, POS, [])
    assert "gate_no_benign" in v.flags and v.benign_fp_rate is None
    v2 = validate_kql(rule, POS, [], GateConfig(require_benign=False))
    assert v2.passed and v2.benign_fp_rate is None


def test_kql_unattributable_projection():
    v = validate_kql('SigninLogs | where UserAgent has "curl" | project UserAgent', POS, BENIGN)
    assert "unattributable" in v.flags


def test_kql_min_positives_threshold():
    rule = 'SigninLogs | where UserAgent has "curl"'
    assert validate_kql(rule, POS, BENIGN, GateConfig(min_positives=2)).flags == {"gate_low_recall"}


# ── dynamic gate: Sigma ─────────────────────────────────────────────────────

S_POS = [
    {"_event_id": "p1", "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
     "CommandLine": "powershell.exe -enc SQBFAFgA", "EventID": 1},
]
S_BEN = [
    {"_event_id": f"b{i}", "Image": r"C:\Windows\explorer.exe", "CommandLine": "explorer.exe", "EventID": 1}
    for i in range(5)
]


def test_sigma_gate_good_rule():
    rule = SIGMA_FIXTURES[0]["rule"]
    v = validate_sigma(rule, S_POS, S_BEN)
    assert v.passed, v.reasons
    assert v.matched_positive_ids == ["p1"]


def test_sigma_gate_over_broad_dynamic():
    rule = {"logsource": {"product": "windows"},
            "detection": {"selection": {"EventID": 1}, "condition": "selection"}}
    v = validate_sigma(rule, S_POS, S_BEN)
    assert {"gate_high_fp", "over_broad"} <= v.flags


def test_validate_dispatch():
    assert validate("SigninLogs | where false", "kql").flags == {"always_false"}
    with pytest.raises(ValueError):
        validate("x", "spl")


# ── sigma_match unit tests ──────────────────────────────────────────────────

def _m(detection, event):
    return compile_rule({"detection": detection})(event)


def test_matcher_case_insensitive_and_wildcards():
    det = {"sel": {"Image": "*\\CMD.EXE"}, "condition": "sel"}
    assert _m(det, {"Image": r"C:\Windows\System32\cmd.exe"})
    assert not _m(det, {"Image": r"C:\cmd.exe.bak"})


def test_matcher_cased_all_re_and_null():
    assert not _m({"s": {"A|cased": "abc"}, "condition": "s"}, {"A": "ABC"})
    assert _m({"s": {"A|contains|all": ["x", "y"]}, "condition": "s"}, {"A": "xzy"})
    assert not _m({"s": {"A|contains|all": ["x", "q"]}, "condition": "s"}, {"A": "xzy"})
    assert _m({"s": {"A|re": r"^\d{3}$"}, "condition": "s"}, {"A": "123"})
    assert _m({"s": {"A": None}, "condition": "s"}, {"B": 1})


def test_matcher_conditions():
    det = {"sel_a": {"A": 1}, "sel_b": {"B": 2}, "filter": {"C": 3},
           "condition": "1 of sel_* and not filter"}
    assert _m(det, {"A": 1, "C": 4})
    assert not _m(det, {"A": 1, "C": 3})
    det["condition"] = "all of them"
    assert _m(det, {"A": 1, "B": 2, "C": 3})
    det["condition"] = "(sel_a or sel_b) and not filter"
    assert _m(det, {"B": 2})


def test_matcher_keywords_and_list_of_maps():
    assert _m({"k": ["mimikatz"], "condition": "k"}, {"CommandLine": "run Mimikatz.exe"})
    assert _m({"s": [{"A": 1}, {"B": 2}], "condition": "s"}, {"B": 2})


def test_matcher_unsupported_modifier():
    with pytest.raises(SigmaUnsupported):
        compile_rule({"detection": {"s": {"A|base64offset|contains": "x"}, "condition": "s"}})


@pytest.mark.parametrize("rule", [
    "title: t\nlogsource: {product: windows}\n",
    "title: t\nlogsource: {product: windows}\ndetection: {sel: {EventID: 10}}\n",
])
def test_validate_sigma_with_positives_flags_uncompilable_rule_instead_of_raising(rule):
    # A model rule with no detection block or no condition must be flagged,
    # not crash the benchmark when positives trigger the dynamic gate.
    v = validate_sigma(rule, positives=[{"EventID": 10}], benign=[])
    assert not v.passed
    assert "missing_predicate" in v.flags
