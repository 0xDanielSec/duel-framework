# ARTEX example configs

`example_manifest.json` is an example episode manifest for a pipeline smoke
test. It is a config, not a results file, and the episodes were chosen for
being well-known techniques, not for representativeness.

| episode_id | technique | EVTX-ATTACK-SAMPLES file | records |
|---|---|---|---|
| eas-ca-lsass-dumpert-memdump | T1003.001 | `Credential Access/sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx` | 15 |
| eas-exec-regsvr32-sct | T1218.010 | `Execution/exec_sysmon_lobin_regsvr32_sct.evtx` | 3 |
| eas-persist-accessibility-osk | T1546.008 | `Persistence/persistence_accessibility_features_osk_sysmon1.evtx` | 3 |

## Train/test split

Splits are episode-level (`engine/episodes/splits.py`): whole episodes go to
one side, and `check_no_leakage` rejects shared event ids or shared attack
EVTX files. With the runner defaults (`--test-frac 0.2 --split-seed 42`):

- train: `eas-ca-lsass-dumpert-memdump`, `eas-persist-accessibility-osk`
- test: `eas-exec-regsvr32-sct`

Three episodes are far too few for a held-out estimate; this split exists to
exercise the split code path.

There is no benign set (EVTX-ATTACK-SAMPLES ships none), so FP rates are
undefined and the gate verdict is `gate_no_benign`.

## Setup (PowerShell)

```powershell
python scripts\fetch_public_evtx.py --source evtx-attack-samples
Copy-Item configs\artex\example_manifest.json data\public_evtx\evtx-attack-samples\
python -c "import json; from pathlib import Path; from engine.episodes.evtx_json_adapter import evtx_to_jsonl; b=Path('data/public_evtx/evtx-attack-samples'); [evtx_to_jsonl(b/s['evtx'], b/s['events']) for e in json.loads((b/'example_manifest.json').read_text())['episodes'] for s in e['steps']]"
```

The manifest must sit next to the data because the adapter rejects step paths
that leave the manifest directory.
