"""Tests for ARTEX benchmark v1: technique map, benign index, think stripping, resumable runner.
No network, no Ollama, no Chainsaw: the LLM and the hunt are fakes."""

import argparse
import csv
import json
from pathlib import Path

import pytest

from engine.episodes.sigma_defender import SigmaDefender, extract_sigma_yaml, strip_think
from engine.episodes.technique_map import load_review, select_sources, targets
from engine.eval.benign_index import BenignSet, build_index, gate_subset, is_eval
from scripts import run_artex_v1 as v1

COLS = ["file", "sha256", "proposed_technique", "evidence", "confidence", "capture_day",
        "computer", "folder", "channels", "event_ids", "records", "duplicate_of"]
SYSMON = "Microsoft-Windows-Sysmon/Operational"


# ── <think> stripping ───────────────────────────────────────────────────────

def test_strip_think_closed_and_unclosed():
    rule = "title: t\ndetection:\n  sel: {EventID: 1}\n  condition: sel"
    assert extract_sigma_yaml(f"<think>title: fake\nmaybe</think>\n```yaml\n{rule}\n```") == rule
    assert extract_sigma_yaml(f"<THINK>reasoning title: x</THINK>{rule}") == rule
    assert strip_think("<think>never closed title: bad") == ""


def test_think_off_only_for_qwen3():
    assert v1.think_for("qwen3:14b") is False
    assert v1.think_for("qwen2.5:14b") is None and v1.think_for("mistral:7b") is None


# ── technique map ───────────────────────────────────────────────────────────

def _row(file, tech, conf="high", day="2020-01-01", comp="H1", chans=f"{SYSMON}:3",
         eids="1:3", dup=""):
    return dict(zip(COLS, [file, file + "sha", tech, "test", conf, day, comp, "f", chans, eids,
                           "3", dup]))


def _write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=COLS)
        w.writeheader()
        w.writerows(rows)


def test_load_review_excludes_low_empty_and_duplicates(tmp_path):
    p = tmp_path / "m.csv"
    _write_csv(p, [_row("a", "T1055"), _row("b", "T1055", conf="low"), _row("c", ""),
                   _row("d", "T1055", dup="a"), _row("e", "T1055", conf="medium")])
    assert [s.file for s in load_review(p)] == ["a", "e"]
    assert [s.file for s in load_review(p, "high")] == ["a"]
    assert [s.file for s in load_review(p, "low")] == ["a", "b", "e"]


def test_targets_day_vs_computer_day_and_channels(tmp_path):
    p = tmp_path / "m.csv"
    _write_csv(p, [_row("a", "T1", day="d1", comp="H1"), _row("b", "T1", day="d1", comp="H2"),
                   _row("c", "T1", day="d2", comp="H1"),
                   _row("d", "T1", day="d3", chans="Security:2"),
                   _row("e", "T2", day="d4")])
    s = {x.file: x for x in load_review(p)}
    samples = list(s.values())
    assert [t.file for t in targets(s["a"], samples, "day")] == ["c"]          # b same day, d no channel
    assert [t.file for t in targets(s["a"], samples, "computer_day")] == ["b", "c"]


def test_select_sources_one_per_day_capped_and_deterministic(tmp_path):
    p = tmp_path / "m.csv"
    rows = [_row(f"x{i}", "T1", day=f"d{i % 7}") for i in range(14)] + [_row("solo", "T2")]
    _write_csv(p, rows)
    samples = load_review(p)
    a = select_sources(samples, 5, 42)
    assert a == select_sources(samples, 5, 42)
    assert len(a) == 5 and len({x.capture_day for x in a}) == 5
    assert all(x.technique == "T1" for x in a)                 # T2 has no target


# ── benign index ────────────────────────────────────────────────────────────

def _recs(n, comp="W10", chan=SYSMON):
    return [{"Computer": comp, "Channel": chan, "EventRecordID": str(i), "EventID": str(1 + i % 3),
             "TimeCreated": "2022-01-01T00:00:00Z", "Image": f"C:\\x{i}.exe"} for i in range(n)]


def test_build_index_split_counts_and_gate_subset_is_fit_only(tmp_path):
    evtx = tmp_path / "Sysmon.evtx"
    evtx.write_bytes(b"fake")
    idx = build_index(evtx, tmp_path / "idx", seed=3, records=_recs(400), reservoir=1000)
    b = BenignSet.load("w", evtx, idx)
    i = b.index
    assert i["eval_total"] + i["fit_total"] == 400 and 120 < i["eval_total"] < 280
    assert sum(i["eval_by_channel_eventid"].values()) == i["eval_total"]
    pool = gate_subset([b], {(SYSMON, "1"), (SYSMON, "2")}, cap=10_000, seed=1)
    assert pool and all(e.fields["EventID"] in ("1", "2") for e in pool)
    assert not any(is_eval(3, 0.5, e.computer, e.channel, e.record_id) for e in pool)
    assert len(gate_subset([b], {(SYSMON, "1")}, cap=5, seed=1)) == 5
    assert b.has_event_ids({"2"}) and not b.has_event_ids({"4688"})
    evtx.write_bytes(b"changed")
    with pytest.raises(ValueError, match="sha256"):
        BenignSet.load("w", evtx, idx)


# ── runner: resume and refusal ──────────────────────────────────────────────

GOOD = ("title: t\ndescription: d\nlogsource: {product: windows, service: sysmon}\n"
        "detection:\n  sel:\n    EventID: 1\n    Image|endswith: '\\\\evil.exe'\n  condition: sel\n")


@pytest.fixture
def world(tmp_path):
    attack = tmp_path / "attack"
    attack.mkdir()
    rows = []
    for j, (name, day) in enumerate([("s1", "d1"), ("s2", "d2"), ("s3", "d3")]):
        (attack / f"{name}.evtx").write_bytes(b"evtx")
        with open(attack / f"{name}.jsonl", "w", encoding="utf-8") as fh:
            for i in range(3):
                fh.write(json.dumps({"Computer": f"A{j}", "Channel": SYSMON, "EventID": "1",
                                     "EventRecordID": str(i), "TimeCreated": f"20{j}-01-01",
                                     "Image": "C:\\evil.exe"}) + "\n")
        rows.append(_row(f"{name}.evtx", "T1059", day=day, comp=f"A{j}"))
    csvp = tmp_path / "map.csv"
    _write_csv(csvp, rows)
    evtx = tmp_path / "benign.evtx"
    evtx.write_bytes(b"benign")
    b = BenignSet.load("win10", evtx, build_index(evtx, tmp_path / "idx", records=_recs(50)))
    args = argparse.Namespace(run_dir=tmp_path / "run", models=["m"], seeds=[1, 2], rounds=2,
                              prompt_variant="fewshot", repair=True, review_csv=csvp,
                              attack_dir=attack, min_confidence="medium", max_sources=5,
                              source_seed=42, gate_cap=1000, limit_sources=0)
    calls = []

    def factory(model, seed):
        def llm(msgs):
            calls.append((model, seed))
            return GOOD
        return SigmaDefender(model, seed, llm=llm, prompt_variant="fewshot", repair=True)

    def hunt(rule, files):
        return [{"path": f, "data": {"Event": {"System": {
            "Computer": "A0", "Channel": SYSMON, "EventRecordID": 0}}}} for f in files
            if f.endswith("s1.evtx")]

    kw = dict(hunt=hunt, defender_factory=factory, samples=load_review(csvp),
              benign_main=[b], benign_all={"win10": [b]}, log=lambda *_: None)
    return args, kw, calls


def _records(run_dir):
    return [json.loads(x) for x in (run_dir / "records.jsonl").read_text().splitlines()]


def test_run_scores_and_resume_skips_completed_keys(world):
    args, kw, calls = world
    v1.run(args, commit="abc", **kw)
    recs = _records(args.run_dir)
    scores = [r for r in recs if r["kind"] == "score"]
    assert len(scores) == 6                                    # 3 sources x 2 seeds
    assert all(r["git_commit"] == "abc" for r in recs)
    s1 = next(r for r in scores if r["source"] == "s1.evtx" and r["seed"] == 1)
    assert s1["eval_status"] == "evaluated" and s1["fit_hit_rate"] > 0
    assert s1["day"]["heldout_sample_rate"] == 0.0 and s1["day"]["gap_sample"] == 1.0
    n_calls = len(calls)
    v1.run(args, commit="abc", **kw)                            # nothing left to do
    assert len(calls) == n_calls and len(_records(args.run_dir)) == len(recs)
    summ = json.loads((args.run_dir / "summary.json").read_text())["summary"]["m"]
    assert summ["evaluated_rules"] == 6 and summ["crashes_unresolved"] == 0


def test_resume_after_partial_run_does_not_redo_attempts(world):
    args, kw, calls = world
    v1.run(args, commit="abc", **kw)
    recs = _records(args.run_dir)
    keep = [r for r in recs if not (r["kind"] == "score" and r["seed"] == 2)]
    (args.run_dir / "records.jsonl").write_text("".join(json.dumps(r) + "\n" for r in keep))
    calls.clear()
    v1.run(args, commit="abc", **kw)
    assert calls == []                                          # attempts replayed, not re-asked
    assert len([r for r in _records(args.run_dir) if r["kind"] == "score"]) == 6


def test_resume_refused_across_commits_and_configs(world):
    args, kw, _ = world
    v1.run(args, commit="abc", **kw)
    with pytest.raises(v1.ResumeRefused, match="commit"):
        v1.run(args, commit="def", **kw)
    args.rounds = 3
    with pytest.raises(v1.ResumeRefused, match="rounds"):
        v1.run(args, commit="abc", **kw)


def test_crash_is_recorded_and_retried(world):
    args, kw, _ = world
    state = {"fail": True}
    real = kw["hunt"]

    def flaky(rule, files):
        if state["fail"]:
            raise RuntimeError("chainsaw exited 1")
        return real(rule, files)
    kw["hunt"] = flaky
    v1.run(args, commit="abc", **kw)
    errs = [r for r in _records(args.run_dir) if r["kind"] == "error"]
    assert errs and "chainsaw exited 1" in errs[0]["error"]
    state["fail"] = False
    v1.run(args, commit="abc", **kw)
    summ = json.loads((args.run_dir / "summary.json").read_text())["summary"]["m"]
    assert summ["crashes_unresolved"] == 0 and summ["crashes_total"] == len(errs)


def test_rule_event_ids():
    assert v1.rule_event_ids(GOOD) == {"1"}
    assert v1.rule_event_ids("detection: {a: {EventID|contains: [10, 11]}, condition: a}") == {"10", "11"}
