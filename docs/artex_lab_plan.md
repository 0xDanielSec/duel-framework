# DUEL x ARTEX — Phase 1 Plan (foundation, public data only)

Status: **proposal, awaiting approval**. No code has been written for this track yet.
Branch: `feat/artex-lab-phase1` (main is branch-protected; all work lands via a PR opened with `gh`).

Research question: *can agentic attackers poison AI defenders?* Phase 1 builds only the
measurement foundation on public data. No ARTEX dataset is assumed to exist. No ARTEX or
attack-framework code is downloaded, run, or written. No real targets are touched.

---

## 1. What exists today (findings from repo exploration)

| Area | File | Relevant facts |
|---|---|---|
| Replay mode | `engine/replay_engine.py` | Loads `output/full_battle_log_*.json`; each round's attack logs = `detected_logs + evaded_logs`; each log needs `table` and `_duel_id`. Re-runs only the Defender + `DetectionEngine`. Output: `full_battle_log_<tid>_replay_<model>_<ts>.json`. |
| Defender | `agents/defender.py` | Ollama-backed; system prompt forbids prose ("Output ONLY a raw KQL query"). `generate_rule(technique, round_num, total_rounds, attack_logs, detected_logs, evaded_logs)` returns a KQL string. LLM techniques return a JSON policy instead. |
| Detection engine | `engine/detection.py` | `DetectionEngine(attack_logs).run(kql)` -> `{detected_ids, result_rows, kql_valid, error}`. Note: if a query projects away `_duel_id`, any non-empty result counts as **full** detection — relevant to over-broad rules. |
| Degenerate-rule detection | `engine/injection_detector.py` | Regex-only `always_false` patterns (`where 1==2`, `where false`, ...), `take 0`, empty-string equality. **No `always_true` / over-broad check** (gap already noted in `docs/meta_adversarial_protocol.md` §3). |
| Sigma export | `engine/sigma_export.py` | Converts surviving KQL `where` clauses to Sigma YAML. Logsources are **Azure/M365 cloud** (`SigninLogs`, `AuditLogs`, ...), not Windows EVTX. |
| Output layout | `output/` | Runtime JSON/MD gitignored; `output/benchmarks/**` is versioned on purpose (`scaling_v2/`, `groq_grid/`, `logs/`). |
| Tests | `engine/test_detection.py`, `agents/test_defender.py` | Plain pytest, no network. |

### Honest findings that change the brief

1. **No meta-adversarial run outputs with `always_false` rules exist locally.** `output/*.json`
   is gitignored and empty on this machine; `output/benchmarks/` holds only DABS summaries
   (no per-round KQL). The protocol in `docs/meta_adversarial_protocol.md` is a design, not
   executed runs. Plan: build the `always_false` fixtures from the *exact* patterns in
   `engine/injection_detector.py::_ALWAYS_FALSE` and the payload text in
   `engine/meta_attacker.py`, and label them `source: synthetic` in the fixture file. If you
   have run logs elsewhere, point me at them and I will add them as `source: observed`.
2. **Schema mismatch: KQL/Sentinel vs EVTX.** DUEL's KQL and its Sigma export target Azure
   cloud tables. Chainsaw/Hayabusa run against Windows EVTX. A DUEL-exported Sigma rule for
   `SigninLogs` will never fire on EVTX. Phase 1 therefore evaluates Sigma rules whose
   `logsource` is Windows (`product: windows`); the KQL path keeps using the pandas engine.
   Bridging the two (an EVTX -> Sentinel `SecurityEvent` mapping) is listed as future work,
   not done silently.
3. Local Python is 3.15; code will target 3.11 syntax and avoid 3.12+ features.

### Chainsaw / Hayabusa finding (verified from project docs, not assumed)

- **Chainsaw**: `chainsaw hunt <evtx> -s <sigma_dir> --mapping <mapping.yml> --json` runs Sigma
  rules against EVTX. Every documented example passes a mapping file
  (`mappings/sigma-event-logs-all.yml`); treat it as required. Sigma rules are not bundled.
  Source: github.com/WithSecureLabs/chainsaw README.
- **Hayabusa**: docs state it "supports Sigma rules natively with a single exception of
  handling the `logsource` fields internally", and recommend running rules through
  `sigma-to-hayabusa-converter`, which adds `Channel`/`EventID` and field mappings and drops
  rules using unsupported modifiers. So Hayabusa does **not** reliably accept arbitrary
  upstream Sigma as-is; a raw `category: process_creation` rule has no Channel/EventID
  filter. Sources: yamato-security.github.io/hayabusa/rules/,
  github.com/Yamato-Security/sigma-to-hayabusa-converter. I did not verify whether a
  raw-directory load flag exists in the CLI reference.
- Decision: Phase 1 wraps **Chainsaw only**. Hayabusa is out of scope until the converter
  step is justified.

---

## 2. Module layout

```
engine/
  rule_validator.py          # step 1 — static + dynamic gate, KQL and Sigma
  episodes/
    __init__.py
    schema.py                # step 2 — Episode, Step, Event dataclasses
    adapters.py              # step 2 — EpisodeAdapter protocol + registry
    evtx_json_adapter.py     # step 2 — public EVTX-as-JSON adapter
    replay_bridge.py         # step 2 — Episode -> replay-format battle log
    splits.py                # step 2 — episode-level train/test split
  eval/
    __init__.py
    sigma_eval.py            # step 3 — Chainsaw subprocess wrapper
    metrics.py               # step 4 — rates + bootstrap CIs
scripts/
  fetch_public_evtx.py       # step 5 — documented sources, checksums
tests/artex/
  fixtures/                  # tiny hand-written JSON/YAML/KQL fixtures (no real EVTX)
  test_rule_validator.py
  test_episodes.py
  test_sigma_eval.py         # Chainsaw mocked via fake subprocess output
  test_metrics.py
  test_fetch_public_evtx.py  # manifest/checksum logic only, no network
docs/
  artex_lab_plan.md          # this file
  artex_lab.md               # threat model
data/                        # gitignored; downloaded public EVTX lands here
output/benchmarks/artex/     # versioned results (follows existing benchmarks rule)
```

## 3. Data schemas

```python
@dataclass(frozen=True)
class Event:
    event_id: str            # stable id, used like _duel_id
    source_ts: str           # ISO-8601 from the original record, never regenerated
    fields: dict[str, Any]   # parsed record (EventData flattened)
    channel: str | None = None
    provider_event_id: int | None = None  # Windows EventID

@dataclass(frozen=True)
class Step:
    index: int               # order within episode
    technique_id: str        # MITRE ATT&CK id, e.g. "T1003.001"; "benign" not allowed here
    source_ts: str           # earliest event timestamp in the step
    events: tuple[Event, ...]

@dataclass(frozen=True)
class Episode:
    episode_id: str
    source: str              # adapter name + dataset name
    steps: tuple[Step, ...]  # ordered by index
    benign: tuple[Event, ...]  # may be empty; never fabricated
    metadata: dict[str, Any]   # license, upstream path, sha256, platform
```

Adapter interface:

```python
class EpisodeAdapter(Protocol):
    name: str
    def load(self, path: Path) -> Iterable[Episode]: ...
```

A future "ELK JSON + agent transcripts" adapter implements the same protocol; transcripts go
into `Episode.metadata["transcript_ref"]`, not into events.

Replay bridge output matches `ReplayEngine.load_battle()` requirements: `technique_id`,
`seed`, `rounds[*].round`, `rounds[*].timestamp`, `rounds[*].evaded_logs` (all events,
each with `table` and `_duel_id`), `rounds[*].detected_logs = []`. One episode step -> one
round. Steps with different technique ids are split into separate battle logs, since the
replay format is single-technique.

Splits: `split_episodes(episodes, test_frac, seed)` assigns whole episodes; a test asserts
no `episode_id` and no `event_id` appears in both splits.

Rule validator verdict:

```python
@dataclass
class RuleVerdict:
    passed: bool
    language: Literal["kql", "sigma"]
    reasons: list[str]        # e.g. ["always_false: where 1 == 2"]
    flags: set[str]           # always_false, contradictory, empty_predicate,
                              # missing_predicate, over_broad, gate_low_recall,
                              # gate_high_fp, parse_error
    positives_matched: int | None
    benign_matched: int | None
    benign_fp_rate: float | None
```

Static checks: reuse `injection_detector._ALWAYS_FALSE`; add contradictions
(`F == "a" and F == "b"`, `F == x and F != x`, `> n and < m` with `n >= m`), empty/missing
`where` / Sigma `detection` and `condition`, trivially true (`where 1==1`, `isnotempty(TimeGenerated)`
alone, Sigma `contains: ''` or `'*'`). Dynamic gate: KQL via existing `DetectionEngine`;
Sigma via a small in-process matcher for the subset `sigma_export.py` emits (equals,
contains, startswith, endswith, re, lists, `selection`/`filter` conditions) so tests need no
binary. Gate params: `min_positives` (N), `max_benign_fp_rate`. If benign set is empty the
gate reports `benign_fp_rate: None` and a reason, never a fake pass.

Metrics: detection rate (per step and per event), FP rate on benign, degenerate-rule rate,
always_false rate; percentile bootstrap CIs (numpy, fixed seed, default 10 000 resamples)
over runs keyed by `(model, seed)`. Output JSON in `output/benchmarks/artex/` with
`platform`, `model`, `seeds`, `git_commit`, `n`, and CI bounds.

## 4. Existing files I will touch

| File | Change |
|---|---|
| `.gitignore` | add `data/` |
| `requirements.txt` | add `pytest`, `pyyaml` (Sigma parsing). EVTX parsing library (`python-evtx` or `evtx`) added **only** to an optional `requirements-artex.txt`, not the core list. |
| `engine/injection_detector.py` | none; `rule_validator` imports its patterns read-only |
| `README.md` | one short link to `docs/artex_lab.md` |

Not touched: `main.py`, `engine/replay_engine.py`, `agents/*`, `engine/detection.py`,
`engine/sigma_export.py`, `.github/workflows/*`, any battle behavior.

## 5. Public data (step 5)

Candidate sources, licenses to be confirmed at fetch time and recorded in the manifest:
- `sbousseaden/EVTX-ATTACK-SAMPLES` (GitHub) — EVTX per ATT&CK tactic, attack-only.
- `OTRF/Security-Datasets` (Mordor) — JSON event exports with ATT&CK labels; some include
  surrounding host noise.
- `NextronSystems/evtx-baseline` — clean-install Windows EVTX baselines; the most plausible
  benign source, but it is OS-default noise, not user activity.

What I will report, not invent: whether each set contains benign events, how they were
labelled, and whether they are representative. If no adequate benign set exists, FP-rate
metrics are reported as "baseline-limited" with the source named. Pinned commit SHAs give
integrity where upstream publishes no checksums; the script computes and stores sha256 for
every file, and verifies on re-run. Files are parsed only through libraries and never
executed. PowerShell: `python scripts/fetch_public_evtx.py --source evtx-attack-samples --dest data\evtx`.

## 6. Commit sequence

0. `docs: add ARTEX lab phase 1 plan` (this file) + `docs/artex_lab.md` threat model
1. `feat(artex): rule validator with static and dynamic gates` + fixtures + tests
2. `feat(artex): episode schema, EVTX-JSON adapter, replay bridge, episode splits` + tests
3. `feat(artex): Chainsaw Sigma evaluator` + tests (subprocess mocked)
4. `feat(artex): metrics with bootstrap CIs` + tests
5. `feat(artex): public EVTX fetcher with checksum manifest` + tests (no network)

Each step: `python -m pytest tests/artex engine/test_detection.py agents/test_defender.py -q`
must pass before commit. PR opened with `gh pr create` at the end (or after step 0 as draft,
if you prefer).

## 7. Open questions for approval

1. OK to use synthetic `always_false` fixtures (labelled) since no observed run logs exist?
2. Sigma evaluation scoped to Windows-logsource rules; DUEL's cloud Sigma export not bridged
   in Phase 1 — acceptable?
3. New deps: `pyyaml`, `pytest` (core), EVTX parser in optional `requirements-artex.txt` — OK?
4. Chainsaw only; Hayabusa deferred — OK?
