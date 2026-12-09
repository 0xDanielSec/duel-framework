"""Tests for engine/eval/sigma_eval.py. Chainsaw is replaced by a fake runner; no binary needed."""

import json
import subprocess
from pathlib import Path

import pytest

from engine.episodes.adapters import get_adapter
from engine.eval import sigma_eval as se
from engine.rule_validator import validate_sigma

FIX = Path(__file__).parent / "fixtures" / "episodes"
RULE = "title: t\ndescription: d\nlogsource: {product: windows}\ndetection:\n  sel: {EventID: 10}\n  condition: sel\n"


def _episode():
    (ep,) = get_adapter("evtx_json").load(FIX / "manifest.json")
    return ep


def _doc(record_id, computer="WS01.lab.local", channel="Microsoft-Windows-Sysmon/Operational"):
    return {"kind": "evtx", "path": "x.evtx", "data": {"Event": {"System": {
        "Computer": computer, "Channel": channel, "EventRecordID": record_id, "EventID": 10}}}}


class FakeRunner:
    def __init__(self, hunt_stdout, returncode=0, version="chainsaw 2.18.1", stderr="boom"):
        self.hunt_stdout, self.rc, self.version, self.stderr = hunt_stdout, returncode, version, stderr
        self.cmds = []

    def __call__(self, cmd, **kw):
        assert kw.get("shell") in (None, False)
        self.cmds.append(cmd)
        if cmd[1] == "--version":
            return subprocess.CompletedProcess(cmd, 0, self.version, "")
        assert Path(cmd[cmd.index("-s") + 1], "rule.yml").read_text(encoding="utf-8") == RULE
        return subprocess.CompletedProcess(cmd, self.rc, self.hunt_stdout, self.stderr if self.rc else "")


@pytest.fixture
def tools(tmp_path, monkeypatch):
    exe = tmp_path / "chainsaw.exe"
    exe.write_bytes(b"not a real binary")
    mapping = tmp_path / "sigma-event-logs-all.yml"
    mapping.write_text("name: test mapping\n", encoding="utf-8")
    monkeypatch.setenv("CHAINSAW_PATH", str(exe))
    monkeypatch.setenv("CHAINSAW_MAPPING", str(mapping))
    return exe, mapping


def test_missing_chainsaw_clear_error(monkeypatch):
    monkeypatch.delenv("CHAINSAW_PATH", raising=False)
    monkeypatch.setattr(se.shutil, "which", lambda _: None)
    with pytest.raises(se.ChainsawNotInstalled, match="never downloads"):
        se.find_chainsaw()


def test_missing_mapping_clear_error(tools, monkeypatch):
    monkeypatch.delenv("CHAINSAW_MAPPING")
    with pytest.raises(se.ChainsawError, match="sigma-event-logs-all.yml"):
        se.find_mapping()


def test_evaluate_per_step_per_event_and_fp(tools):
    exe, mapping = tools
    hits = [
        {"kind": "individual", "name": "t", "document": _doc(501)},
        {"kind": "aggregate", "name": "t", "documents": [_doc(100), _doc(9999)]},
    ]
    runner = FakeRunner(json.dumps(hits))
    r = se.evaluate_rule(RULE, _episode(), runner=runner)
    hunt = runner.cmds[0]
    assert hunt[:2] == [str(exe), "hunt"] and "--json" in hunt
    assert hunt[hunt.index("--mapping") + 1] == str(mapping)
    assert r.status == "evaluated" and r.chainsaw_version == "chainsaw 2.18.1"
    assert r.mapping_sha256 == se.sha256_file(mapping)
    assert [s["detected"] for s in r.per_step] == [False, True]
    assert r.per_step[1]["events_detected"] == 1
    assert r.detection_rate == pytest.approx(1 / 3)
    assert r.step_detection_rate == 0.5
    assert (r.benign_hits, r.benign_total, r.benign_fp_rate) == (1, 2, 0.5)
    assert r.unmapped_hits == 1


def test_banner_before_json_and_empty_output():
    assert se.parse_chainsaw_json("banner text\n[]") == []
    assert se.parse_chainsaw_json("") == []
    with pytest.raises(se.ChainsawError):
        se.parse_chainsaw_json("no json here")


def test_nonzero_exit_raises(tools):
    with pytest.raises(se.ChainsawError, match="exited 2"):
        se.evaluate_rule(RULE, _episode(), runner=FakeRunner("", returncode=2))


def test_validator_rejection_skips_chainsaw():
    bad = "title: t\nlogsource: {product: azure}\ndetection:\n  sel: {A: 1}\n  condition: sel\n"
    v = validate_sigma(bad)
    r = se.evaluate_rule(bad, _episode(), verdict=v,
                         runner=lambda *a, **k: pytest.fail("chainsaw must not run"))
    assert r.status == "rejected_by_validator" and any("wrong_logsource" in x for x in r.reasons)


def test_missing_description_is_chainsaw_incompatible():
    rule = RULE.replace("description: d" + chr(10), "")
    r = se.evaluate_rule(rule, _episode(), runner=lambda *a, **k: pytest.fail("must not run"))
    assert r.status == "chainsaw_incompatible"
    assert r.reasons == ["missing required field 'description'"]


def test_load_time_rejection_message(tools):
    runner = FakeRunner("", returncode=1,
                        stderr="[x] No valid detection rules were found in the provided paths")
    with pytest.raises(se.ChainsawError, match="rejected the rule at load time"):
        se.evaluate_rule(RULE, _episode(), runner=runner)


def test_ignored_fit_events_are_not_scored(tools):
    from dataclasses import replace
    ep = _episode()
    fit = [e for e in ep.benign if e.record_id == 100]
    assert fit, "fixture must contain benign record 100"
    scored = replace(ep, benign=tuple(e for e in ep.benign if e.record_id != 100))
    hits = [{"kind": "aggregate", "name": "t", "documents": [_doc(100), _doc(501)]}]
    r = se.evaluate_rule(RULE, scored, runner=FakeRunner(json.dumps(hits)), ignore_events=fit)
    assert r.ignored_hits == 1 and r.unmapped_hits == 0
    assert (r.benign_hits, r.benign_total) == (0, len(scored.benign))
    with pytest.raises(se.ChainsawError, match="ignored"):
        se.evaluate_rule(RULE, ep, runner=FakeRunner("[]"), ignore_events=fit)
