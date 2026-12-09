r"""
Opt-in integration test against a real Chainsaw binary and the fetched public data.
Skipped unless CHAINSAW_PATH, CHAINSAW_MAPPING are set and data/ holds
evtx-attack-samples (never runs in CI). Needs python-evtx.

PowerShell:
    $env:CHAINSAW_PATH = "C:\Users\<you>\tools\chainsaw\chainsaw.exe"
    $env:CHAINSAW_MAPPING = "C:\Users\<you>\tools\chainsaw\mappings\sigma-event-logs-all.yml"
    .\.venv\Scripts\python.exe -m pytest tests/artex/test_chainsaw_integration.py -v
"""

import json
import os
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = (ROOT / "data" / "public_evtx" / "evtx-attack-samples" / "Credential Access"
          / "sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx")

pytestmark = pytest.mark.skipif(
    not (os.environ.get("CHAINSAW_PATH") and os.environ.get("CHAINSAW_MAPPING") and SAMPLE.exists()),
    reason="needs CHAINSAW_PATH, CHAINSAW_MAPPING and fetched evtx-attack-samples",
)

RULE = r"""title: Sysmon process access to lsass
description: Any process opening a handle to lsass.exe (Sysmon EID 10)
status: experimental
level: low
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
  condition: selection
"""


def test_real_chainsaw_agrees_with_in_process_matcher(tmp_path):
    pytest.importorskip("Evtx")
    from engine.episodes.adapters import get_adapter
    from engine.episodes.evtx_json_adapter import evtx_to_jsonl
    from engine.eval.sigma_eval import evaluate_rule
    from engine.rule_validator import GateConfig, validate_sigma

    evtx_to_jsonl(SAMPLE, tmp_path / "step.jsonl")
    shutil.copy(SAMPLE, tmp_path / "step.evtx")
    (tmp_path / "manifest.json").write_text(json.dumps({"episodes": [{
        "episode_id": "it", "steps": [{"technique_id": "T1003.001",
                                       "events": "step.jsonl", "evtx": "step.evtx"}]}]}))
    (ep,) = get_adapter("evtx_json").load(tmp_path / "manifest.json")

    res = evaluate_rule(RULE, ep)
    assert res.status == "evaluated" and res.chainsaw_version.startswith("chainsaw")
    assert res.unmapped_hits == 0
    v = validate_sigma(RULE, [e.flat() for e in ep.steps[0].events], [],
                       GateConfig(require_benign=False))
    assert res.per_step[0]["events_detected"] == v.positives_matched > 0
