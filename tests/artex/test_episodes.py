"""Tests for engine/episodes (schema, adapter, replay bridge, splits). No network."""

import json
from pathlib import Path

import pytest

from engine.episodes.adapters import EpisodeAdapter, available, get_adapter
from engine.episodes.evtx_json_adapter import EvtxJsonAdapter, flatten_record
from engine.episodes.replay_bridge import episode_to_battle_logs, write_battle_logs
from engine.episodes.schema import Episode, Event, Step
from engine.episodes.splits import LeakageError, check_no_leakage, split_episodes

FIX = Path(__file__).parent / "fixtures" / "episodes"


def _load():
    return list(get_adapter("evtx_json").load(FIX / "manifest.json"))


def _ev(i, ts="2024-01-01T00:00:00Z", prefix="f"):
    return Event(event_id=f"{prefix}:c:{i}", source_ts=ts, fields={"EventID": "1"},
                 channel="c", record_id=i, computer="h")


def _ep(eid, ids, evtx=None):
    return Episode(episode_id=eid, source="t",
                   steps=(Step(0, "T1059", "2024", tuple(_ev(i, prefix=eid) for i in ids), evtx),))


def test_adapter_registry_and_protocol():
    assert "evtx_json" in available()
    assert isinstance(EvtxJsonAdapter(), EpisodeAdapter)
    with pytest.raises(KeyError):
        get_adapter("nope")


def test_load_manifest_steps_and_benign():
    (ep,) = _load()
    assert ep.episode_id == "ep-a"
    assert [s.technique_id for s in ep.steps] == ["T1059.001", "T1003.001"]
    assert [e.record_id for e in ep.steps[1].events] == [500, 501]  # sorted by source_ts
    assert ep.steps[1].source_ts == "2024-01-01T10:00:01.000Z"
    assert len(ep.benign) == 2 and ep.benign_evtx_paths
    assert ep.metadata["chronological"] is True
    assert ep.steps[0].events[0].match_key == ("ws01.lab.local", "microsoft-windows-sysmon/operational", 499)


def test_flatten_nested_evtx_dump_shape():
    rec = json.loads((FIX / "step_exec.jsonl").read_text(encoding="utf-8"))
    f = flatten_record(rec)
    assert f["EventID"] == 1 and f["TimeCreated"].startswith("2024")
    assert f["CommandLine"].startswith("powershell.exe")
    assert f["Provider_Name"] == "Microsoft-Windows-Sysmon"


def test_manifest_path_escape_rejected(tmp_path):
    (tmp_path / "m.json").write_text(json.dumps({"episodes": [{
        "episode_id": "x", "steps": [{"technique_id": "T1059", "events": "../../etc/passwd"}]}]}))
    with pytest.raises(ValueError, match="escapes"):
        list(EvtxJsonAdapter().load(tmp_path / "m.json"))


def test_schema_validation():
    with pytest.raises(ValueError):
        Step(0, "benign", "t", (_ev(1),))
    with pytest.raises(ValueError):
        Step(0, "T1059", "t", ())
    with pytest.raises(ValueError):
        Episode("e", "s", (Step(1, "T1059", "t", (_ev(1),)),))
    with pytest.raises(ValueError, match="both attack and benign"):
        Episode("e", "s", (Step(0, "T1059", "t", (_ev(1),)),), benign=(_ev(1),))


def test_replay_bridge_matches_replay_engine(tmp_path):
    from engine.replay_engine import ReplayEngine
    (ep,) = _load()
    logs = episode_to_battle_logs(ep, seed=7)
    assert [l["technique_id"] for l in logs] == ["T1059.001", "T1003.001"]
    rnd = logs[1]["rounds"][0]
    assert rnd["detected_logs"] == [] and len(rnd["evaded_logs"]) == 2
    log0 = rnd["evaded_logs"][0]
    assert log0["table"] == "WindowsEvent" and log0["_duel_id"]
    assert log0["EventData"]["TargetImage"].endswith("lsass.exe")
    paths = write_battle_logs(ep, tmp_path, seed=7)
    eng = ReplayEngine(paths[1])
    data = eng.load_battle()
    assert eng.technique_id == "T1003.001" and eng.total_rounds == 1 and data["seed"] == 7
    assert eng.original_date == "2024-01-01"


def test_split_is_by_episode_and_deterministic():
    eps = [_ep(f"e{i}", [i * 10, i * 10 + 1]) for i in range(10)]
    tr, te = split_episodes(eps, 0.3, seed=1)
    assert len(te) == 3 and len(tr) == 7
    assert {e.episode_id for e in tr}.isdisjoint({e.episode_id for e in te})
    tr2, te2 = split_episodes(list(reversed(eps)), 0.3, seed=1)
    assert [e.episode_id for e in te] == [e.episode_id for e in te2]


def test_leakage_detected():
    a, b = _ep("a", [1]), _ep("b", [1])
    b = Episode("b", "t", (Step(0, "T1059", "t", (_ev(1, prefix="a"),)),))
    with pytest.raises(LeakageError):
        check_no_leakage([a], [b])
    c, d = _ep("c", [1], evtx="x.evtx"), _ep("d", [2], evtx="x.evtx")
    with pytest.raises(LeakageError, match="EVTX"):
        check_no_leakage([c], [d])
    with pytest.raises(LeakageError):
        split_episodes([a, a])


def test_xml_record_to_flat():
    pytest.importorskip("defusedxml")
    from engine.episodes.evtx_json_adapter import xml_record_to_flat
    xml = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
           '<Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4688</EventID>'
           '<EventRecordID>42</EventRecordID><TimeCreated SystemTime="2024-01-01T00:00:00Z"/>'
           '<Channel>Security</Channel><Computer>DC01</Computer></System>'
           '<EventData><Data Name="NewProcessName">C:\\x.exe</Data></EventData></Event>')
    f = xml_record_to_flat(xml)
    assert f == {"Provider_Name": "Microsoft-Windows-Security-Auditing", "EventID": "4688",
                 "EventRecordID": "42", "TimeCreated": "2024-01-01T00:00:00Z",
                 "Channel": "Security", "Computer": "DC01", "NewProcessName": "C:\\x.exe"}


def test_xml_entity_expansion_blocked():
    pytest.importorskip("defusedxml")
    from engine.episodes.evtx_json_adapter import xml_record_to_flat
    bomb = '<!DOCTYPE r [<!ENTITY a "aaaa">]><Event><System/></Event>'
    with pytest.raises(Exception):
        xml_record_to_flat(bomb)


def test_shared_benign_allowed_but_not_attack_relabelled_as_benign():
    shared = (_ev(9, prefix="ben"),)
    a = Episode("a", "t", _ep("a", [1]).steps, shared)
    b = Episode("b", "t", _ep("b", [2]).steps, shared)
    check_no_leakage([a], [b])          # one benign baseline for every episode is fine
    c = Episode("c", "t", _ep("c", [3]).steps, (_ev(1, prefix="a"),))
    with pytest.raises(LeakageError, match="benign"):
        check_no_leakage([a], [c])
