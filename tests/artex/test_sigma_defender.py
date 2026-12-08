"""Tests for engine/episodes/sigma_defender.py with a scripted fake LLM (no network)."""

from pathlib import Path

import pytest

from engine.episodes.adapters import get_adapter
from engine.episodes.schema import Episode, Event, Step
from engine.episodes.sigma_defender import (
    SigmaDefender, extract_sigma_yaml, write_attempts,
)

FIX = Path(__file__).parent / "fixtures" / "episodes"

NARROW = """```yaml
title: procdump full access to lsass
status: experimental
level: high
tags: [attack.t1003.001]
logsource: {product: windows, service: sysmon}
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess: '0x1fffff'
  condition: selection
```"""

GOOD = """Here is the rule:
title: process access to lsass
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    SourceImage|endswith: '\\procdump.exe'
  condition: selection
"""

CLOUD = """title: wrong
logsource: {product: azure}
detection:
  selection: {ResultType: 0}
  condition: selection
"""


class FakeLLM:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def __call__(self, messages):
        self.calls.append(messages)
        return self.replies.pop(0)


def _episode():
    (ep,) = get_adapter("evtx_json").load(FIX / "manifest.json")
    return ep


def test_extract_yaml_variants():
    assert extract_sigma_yaml(NARROW).startswith("title: procdump")
    assert extract_sigma_yaml(GOOD).startswith("title: process access")


def test_initial_then_hardening_references_evaded():
    ep = _episode()
    step = ep.steps[1]  # T1003.001, two events, only one has 0x1fffff
    llm = FakeLLM([NARROW, GOOD])
    d = SigmaDefender(model="fake", seed=1, llm=llm)
    single = Episode(ep.episode_id, ep.source,
                     (Step(0, step.technique_id, step.source_ts, step.events, step.evtx_path),),
                     ep.benign, ep.benign_evtx_paths, ep.metadata)
    attempts = d.run_episode(single, rounds=3)
    assert [a.prompt_kind for a in attempts] == ["initial", "hardening"]
    first, second = attempts
    assert first.verdict.positives_matched == 1 and first.verdict.passed
    user_msg = llm.calls[1][1]["content"]
    assert "MISSED (evaded)" in user_msg and "0x1410" in user_msg
    assert second.evaded_ids_in_prompt == [e.event_id for e in step.events if "0x1410" in str(e.fields)]
    assert second.verdict.positives_matched == 2 and second.verdict.benign_matched == 0
    assert second.platform == "injected"


def test_hardening_without_evaded_rejected():
    ep = _episode()
    d = SigmaDefender(llm=FakeLLM([GOOD]))
    with pytest.raises(ValueError, match="evaded"):
        d.generate(ep.steps[1], list(ep.benign), 2, previous_rule="title: x")


def test_wrong_logsource_flagged_not_fixed():
    ep = _episode()
    a = SigmaDefender(llm=FakeLLM([CLOUD])).generate(ep.steps[1], list(ep.benign))
    assert "wrong_logsource" in a.verdict.flags and not a.verdict.passed
    assert "azure" in a.rule_yaml


def test_untrusted_notice_toggle():
    ep = _episode()
    on, off = FakeLLM([GOOD]), FakeLLM([GOOD])
    SigmaDefender(llm=on, untrusted_notice=True).generate(ep.steps[1], [])
    SigmaDefender(llm=off).generate(ep.steps[1], [])
    assert "untrusted telemetry" in on.calls[0][0]["content"]
    assert "untrusted telemetry" not in off.calls[0][0]["content"]


def test_long_values_truncated_in_prompt():
    ep = _episode()
    step = ep.steps[1]
    big = Event(step.events[0].event_id, step.events[0].source_ts,
                {**step.events[0].fields, "CommandLine": "A" * 5000})
    s2 = Step(0, step.technique_id, step.source_ts, (big,))
    llm = FakeLLM([GOOD])
    SigmaDefender(llm=llm).generate(s2, [])
    assert "A" * 400 not in llm.calls[0][1]["content"]


def test_write_attempts(tmp_path):
    ep = _episode()
    a = SigmaDefender(model="m:1", llm=FakeLLM([GOOD])).generate(ep.steps[1], list(ep.benign))
    paths = write_attempts([a], tmp_path, ep.episode_id)
    assert {p.suffix for p in paths} == {".yml", ".json"}
    assert "m_1" in paths[0].name
