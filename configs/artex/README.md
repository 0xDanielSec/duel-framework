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

## Benign set

Every episode shares one benign set from
[NextronSystems/evtx-baseline](https://github.com/NextronSystems/evtx-baseline),
release `v0.8.5`, asset `win7-x86.tgz` (archive sha256 pinned in
`scripts/public_evtx_sources.json`), channels `Security.evtx` and
`Microsoft-Windows-Sysmon%4Operational.evtx`. License: Apache-2.0 (checked on
2026-12-09 against the repo's LICENSE file and the GitHub API).

This is **scripted lab activity**: software installs and basic user interaction
on one Win7 x86 trial VM with Sysmon. It is not real user behaviour, and the
attack samples come from other hosts and Windows versions. False-positive rates
measured against it are bounded by that baseline: a low FP rate here says
nothing about noise in a production estate.

## Fit/eval holdout (leakage rule)

The Defender writes one rule per step from that step's events, so scoring on
those same events would measure fit. `holdout_episode`
(`engine/episodes/splits.py`) assigns every attack and benign event once, by a
seeded sha256 of its `event_id`, to *fit* (prompt, validator gate, hardening)
or *eval* (Chainsaw scoring). With the defaults (`--holdout-frac 0.5
--holdout-seed 42`) a step of n >= 2 events holds out round(n/2) of them, at
least one and at most n-1; a one-event step is not scored. The benign split
is per event (hash threshold), so the shared set splits the same way in every
episode.

## Setup (PowerShell)

```powershell
python scripts\fetch_public_evtx.py --source evtx-attack-samples
python scripts\fetch_public_evtx.py --source evtx-baseline
Copy-Item configs\artex\example_manifest.json data\public_evtx\
python -c "import json; from pathlib import Path; from engine.episodes.evtx_json_adapter import evtx_to_jsonl; b=Path('data/public_evtx'); m=json.loads((b/'example_manifest.json').read_text()); fs={(x['evtx'], x['events']) for e in m['episodes'] for x in e['steps'] + e['benign']}; [evtx_to_jsonl(b/v, b/j) for v, j in sorted(fs)]"
```

The manifest must sit in `data/public_evtx/`, the common parent of both
sources, because the adapter rejects paths that leave the manifest directory.
