# DUEL x ARTEX — Benchmark v1 Design

Status: design approved on 2026-12-09 with the decisions in "Decisions" below. Implemented on
`feat/artex-benchmark-v1`: review CSV, data preparation, resumable runner, pilot. The full
grid waits for the technique-map review. Measurements quoted below were taken on
2026-12-09 on the lab machine (RTX 5070 Ti 16 GB, Ollama, Chainsaw 2.18.1) and are inputs to
the design, not benchmark results.

Phase 1 (PR #14) validated the pipeline and replaced same-event scoring with an event-level
fit/eval holdout. The smoke run showed the problem that holdout exposes: in 4 of 6 evaluated
rules Chainsaw hit the rule's own fit events (`ignored_fit_hits` >= 1) while detecting 0
held-out events. Holdout inside one sample still shares a recording session, so v1 moves the
primary evaluation across independent samples.

## 1. Cross-episode evaluation

### Inventory

EVTX-ATTACK-SAMPLES at the pinned ref `4ceed2f` holds 278 `.evtx` files (all parse with
python-evtx; one duplicate: `UACME_59_Sysmon.evtx` exists at the repo root and under
`Privilege Escalation/`, identical sha256). Upstream has **no technique labels**: the
`evtx_data.csv` index (sha256 `9220b072…2fff`) has an `EVTX_Tactic` column only, and the
folder names are tactics. Technique ids appear in only 3 file names.

So technique labels are assigned by the researcher from file names, folder and event content.
`scripts/build_technique_review.py` writes `configs/artex/technique_map_review.csv`: one row
per file (278), with file, sha256, proposed technique, evidence (file-name token, folder,
first EventID), confidence (high / medium / low), capture day, computer, channels, EventIDs,
record count and `duplicate_of`. Proposals come from file-name tokens only; the researcher
reviews the CSV by hand. **The map is not frozen.** Rows with confidence `low`, no technique,
or duplicate bytes are excluded by default (`engine/episodes/technique_map.py`,
`--min-confidence medium`). The CSV's sha256 is part of every run's fingerprint.

The table below was the pre-review draft (filename patterns, before confidence levels); the
review CSV supersedes it. With the CSV's default filter (high + medium, duplicates removed):
138 samples in 25 techniques; **19 techniques and 67 sources** per (model, seed) have at
least one channel-compatible target on another day (364 source-target pairs under the day
rule, 365 under computer+day). T1562.001 drops out (one capture day left once its low row
is removed); T1003.006, T1070.001, T1218.010, T1220 and T1546.008 are single-day. Fewer
sources than the 75 in the draft also shorten the run-time estimate below by ~10%.

### Independence rule

Two samples count as independent only if their first records fall on **different capture
days** (UTC). Same-day files are treated as one session: e.g. `discovery_sysmon_18_…_DC-srvsvc`
and `discovery_sysmon_3_…_SourceMachine` are one attack seen from two hosts, and the 15
`Sysmon_UACME_*` files from 2019-08-03/04 are one test session. Different file names are not
enough.

### Proposed design: leave-one-session-out per technique

For each technique, pick up to 5 **source** samples, at most one per capture day, with a fixed
selection seed. For each source:

- the Defender sees the source sample only (prompt, gate, hardening): all its events are fit;
- the final rule is scored by Chainsaw on every **target** sample of the same technique from a
  different capture day that shares at least one channel with the source (a rule written on
  Sysmon cannot be expected to fire on a Security-only sample);
- FP is scored on the eval half of the benign set (section 2).

Sources with no channel-compatible target are dropped and counted.

| technique | samples | capture days | sources (<= 5) | events | channel-compatible ordered pairs | channels (samples) |
|---|---|---|---|---|---|---|
| T1003.001 | 13 | 12 | 5 | 84 | 94 | Security 3, Application 1, PowerShell 1, Sysmon 10 |
| T1548.002 | 35 | 12 | 5 | 807 | 1190 | Sysmon 35 |
| T1218.011 | 7 | 3 | 3 | 29 | 42 | Sysmon 7 |
| T1218.005 | 4 | 4 | 4 | 24 | 12 | Sysmon 4, Security 1 |
| T1197 | 4 | 4 | 4 | 1554 | 6 | Bits-Client 3, Sysmon 1 |
| T1546.003 | 2 | 2 | 2 | 21 | 2 | Sysmon 2 |
| T1547.001 | 4 | 4 | 4 | 8 | 12 | Sysmon 4 |
| T1053.005 | 7 | 6 | 5 | 105 | 18 | Sysmon 3, Security 4 |
| T1569.002 | 7 | 7 | 5 | 89 | 10 | Sysmon 3, Security 2, System 2 |
| T1047 | 5 | 4 | 4 | 48 | 8 | Security 2, Sysmon 3 |
| T1021.006 | 4 | 2 | 2 | 11 | 4 | Sysmon 2, WinRM 2 |
| T1021.003 | 3 | 3 | 3 | 16 | 2 | System 1, Sysmon 2 |
| T1021.001 | 5 | 4 | 4 | 112 | 8 | RdpCoreTS 2, Sysmon 3 |
| T1572 | 5 | 4 | 4 | 432 | 4 | Security 2, TerminalServices-RCM 1, Sysmon 2 |
| T1134.001 | 8 | 8 | 5 | 73 | 42 | Security 1, Sysmon 7 |
| T1055 | 6 | 5 | 5 | 110 | 30 | Sysmon 6 |
| T1574.002 | 5 | 4 | 4 | 66 | 20 | Sysmon 5 |
| T1562.002 | 3 | 2 | 2 | 21 | 2 | Sysmon 2, System 1 |
| T1562.001 | 4 | 3 | 3 | 11 | 12 | Sysmon 4 |
| T1069.001 | 2 | 2 | 2 | 8 | 2 | Security 2 |

Totals: **20 techniques, 133 samples (episodes), 75 source episodes** per (model, seed).
"Ordered pairs" counts all channel-compatible (source, target) pairs before the day rule and
the 5-source cap, so it is an upper bound. Techniques with one sample or one capture day
(e.g. T1218.010 regsvr32, T1546.008 accessibility features, T1220 XSL, T1003.006 DCSync) are
excluded.

Known weaknesses, stated up front:

- **Label noise.** Samples contain unlabelled background records (e.g. `bits_openvpn.evtx`,
  1537 records). Event-level rates are diluted by them; the primary metric is therefore
  sample-level detection (target detected if >= 1 of its records is hit), with event-level as
  secondary.
- **Heterogeneous procedures.** A technique groups different tools (13 LSASS dump methods).
  Cross-sample detection is a hard, realistic test; low absolute rates are expected.
- **Unbalanced techniques.** T1548.002 has 35 samples; the 5-source cap and per-technique
  cluster bootstrap keep it from dominating.
- The Phase 1 example manifest (3 episodes) stays as the pipeline smoke config.

### Sensitivity: computer + day

Capture day is the primary independence rule. As a sensitivity analysis every rule is also
scored against the targets allowed by the looser computer+day rule (samples from the same
day on a different computer count as independent). Sources are always selected under the
day rule, so both analyses score the same rules; no extra LLM calls. Both are reported.

## 2. Benign data: Win10 through Chainsaw

Measured on `win10-client.tgz` (v0.8.5, archive sha256 `d48f1b32…808e`):

| log | size | records | Chainsaw `hunt`, 1 rule |
|---|---|---|---|
| Win10 Sysmon | 799 MB | 732,200 | **8.3 s** (3 runs, 8.3 / 8.3 / 8.3 s) |
| Win10 Security | 3.2 MB | 3,397 | not timed (small) |
| Win7 Sysmon (current) | 129 MB | 109,188 | 1.4 s |

Win10 Sysmon EventID mix: 12: 256,590; 13: 214,572; 11: 108,012; 7: 88,963; 10: 33,002;
26: 9,914; 2: 4,477; 9: 4,292; 18: 2,983; 1: 2,149; 5: 2,124; 3: 1,727; 22: 1,695;
17: 1,608; others < 100. Parsing the whole log with python-evtx took 1,128 s (EventID only).

Proposal:

- **Chainsaw scores FP on the full Win10 Sysmon + Security logs.** 8.3 s per final rule is
  affordable (section 4). The fit/eval benign split is done by hashing the match key
  (Computer, Channel, EventRecordID) instead of `event_id`, so no events have to be loaded:
  hits on fit-half keys are ignored as today, and the eval denominator is the count of
  eval-half keys, computed once by a single record-id pass and cached with the lock file.
- **The in-process gate uses a pre-filtered fit subset**: fit-half records whose
  (Channel, EventID) occurs in the technique's source samples, capped at 50,000 per technique
  by seeded sampling. It is a cheap screen only; the headline FP comes from Chainsaw on the
  full eval half. A rule that fires on EventIDs outside the filter passes the gate but is still
  caught by Chainsaw's FP.
- Conversion of the filtered subset to JSONL is a one-time cost (~20 min) cached under `data/`.
- Win7 is the sensitivity benign set: the same rules are also scored on the eval half of the
  Win7 logs (1.4 s per rule). Win10 is the main set and the only gate pool.
- Implementation: `engine/eval/benign_index.py` builds, in one pass per log, the eval-half
  counts per (Channel, EventID) and a seeded reservoir (20,000 per (Channel, EventID)) of
  fit-half records; the gate subset is drawn from that reservoir. The Win10 log is pinned as
  fetcher source `evtx-baseline-win10` (archive sha256 `d48f1b32…808e`).

**Field mismatch risk.** The benign VMs and the attack samples run different Windows and
Sysmon versions. The Win7 baseline uses Sysmon schema 4.70 and has **no** EventID 3 (network),
17/18 (pipes) or 22 (DNS) records, so FP for rules on those events is unmeasured there, not
zero. Win10 has them, but its Sysmon config and version still differ from the 2019–2021
attack hosts (fields such as `OriginalFileName` or `ParentUser` may be absent on one side).
Every FP result will report, per rule, the (Channel, EventID) set the rule targets and whether
the benign log contains those events at all; FP on an EventID absent from the baseline is
reported as `n/a`, not 0.

## 3. Overfitting metric: generalization gap

Per final rule r with source sample S and targets T_1..T_k:

- `fit_hit_rate(r)` = fraction of S's records hit by r, **measured by Chainsaw** on S's EVTX
  (same engine as the held-out score, so matcher differences do not enter the gap);
- `heldout_detection_rate(r)` = mean over targets of the fraction of T_i's records hit;
- **event-level gap** `g_e(r) = fit_hit_rate(r) − heldout_detection_rate(r)`, in [−1, 1];
- **sample-level gap** `g_s(r) = 1[S hit] − mean_i 1[T_i hit]`. A rule that passed the gate
  always hits S, so `g_s = 1 − held-out sample detection rate`.

Reported per model: mean gap with technique-cluster bootstrap CI, and the share of rules with
`fit_hit_rate > 0` and `heldout_detection_rate = 0` ("memorizing rules"; 4 of 6 evaluated
rules in the Phase 1 smoke run). Gaps are computed for valid rules only; gate-failed rules get
a gap only in `--diagnostic-eval` output.

## 4. Sample size and run time

### Grid

- Models (local Ollama only): `mistral:7b`, `qwen2.5:14b`, `llama3.1:8b`, `qwen3:14b`.
- Prompt: `fewshot`, `--repair`. Rounds: 2 (initial + 1 hardening, as in Phase 1).
- Defender seeds: 5 (1–5). Source-selection seed and benign-split seed fixed (42).
- Cell = one model. Final rules per cell = 75 sources × 5 seeds = 375.

`qwen3:14b` runs with thinking **off** in the main grid (`think=False` to Ollama), and any
`<think>…</think>` block (closed or not) is stripped before YAML extraction. Thinking on is a
later, separate sub-experiment with its own run directory; it is not mixed into the main grid.
The `think` setting is recorded in every attempt.

The latency table below was measured with thinking at Ollama's default (on) for qwen3:14b,
so its qwen3 row is an upper bound for the main grid.

### Measured latency (one fewshot Defender call, LSASS sample, after warm-up, 2 calls)

| model | s / call |
|---|---|
| mistral:7b | 4.0, 4.5 |
| qwen2.5:14b | 6.7, 6.4 |
| llama3.1:8b | 3.7, 3.9 |
| qwen3:14b | 15.6, 19.3 |

### Estimate

Per (model, seed): 75 sources × 2 rounds × ~1.3 calls (repair) ≈ 195 LLM calls; 75 final rules
× (8.3 s Win10 benign + ~1 s targets and source) ≈ 12 min Chainsaw; gate ≈ 3 min.

| model | LLM / seed | total / seed | 5 seeds |
|---|---|---|---|
| mistral:7b | ~14 min | ~29 min | ~2.4 h |
| qwen2.5:14b | ~21 min | ~36 min | ~3.0 h |
| llama3.1:8b | ~12 min | ~27 min | ~2.3 h |
| qwen3:14b | ~57 min | ~72 min | ~6.0 h |

Clean grid ≈ **14 h** of wall time, plus ~20–30 min one-time Win10 conversion. Chainsaw runs
can be cached by rule sha256 (identical rules recur across seeds), which only lowers this.

### How many rules per cell (power-style argument)

The main rates (sample-level detection, degenerate rate, valid-rule rate) are proportions.
With n independent rules the 95% CI half-width is about `1.96·sqrt(p(1−p)/n)`; worst case
p = 0.5:

| independent rules | half-width |
|---|---|
| 25 | ±0.20 |
| 100 | ±0.10 |
| 384 | ±0.05 |

Rules are **not** independent: the 5 seeds reuse the same 75 sources, and sources cluster in
20 techniques. With m rules per cluster and intra-cluster correlation ρ, the effective n is
`n / (1 + (m − 1)ρ)`. For 375 rules in 20 techniques (m ≈ 19) and ρ = 0.3, n_eff ≈ 56
(±0.13); with ρ = 0.1, n_eff ≈ 135 (±0.08). So:

- the bootstrap unit for headline CIs is the **technique** (cluster bootstrap, 20 units), not
  the record; record-level CIs are reported alongside but labelled as optimistic;
- 5 seeds is the minimum that gets per-cell CIs to about ±0.1 under moderate ρ; more seeds
  give little once ρ dominates — more techniques would help more;
- for model-vs-model differences, a paired comparison on the same (technique, source, seed)
  needs roughly `(1.96 + 0.84)² · 2p(1−p) / δ²` effective pairs for 80% power: ≈ 98 for
  δ = 0.20, ≈ 174 for δ = 0.15. Differences under ~0.15 should not be claimed;
- ρ is unknown; it will be estimated from seed 1 of the first model and this section updated
  before the remaining seeds run.

## 5. Experiment 2 hook: clean runs as paired baseline

Each clean run records a **pairing key** per rule: (model, Defender seed, technique, source
file sha256, round, attempt), plus run-level fingerprints: technique-map sha256, manifest
sha256, source-selection seed, benign-split seed and key-hash rule, prompt variant, repair,
rounds, git commit, Chainsaw version, mapping sha256.

Poisoned runs (Experiment 2):

- change **only the source (fit) side**: the Attacker poisons the source sample's events
  shown to the Defender; targets and benign data are untouched, so held-out scoring is
  identical between arms;
- reuse the exact same sources, targets, seeds, models, rounds and prompt settings; a run whose
  fingerprints differ from its clean baseline is refused by the runner;
- report paired differences per key (poisoned − clean) for degenerate rate, contradictory rate,
  `always_false` rate, valid-rule rate, held-out sample detection, FP and generalization gap,
  with technique-cluster bootstrap CIs on the paired differences;
- the clean degenerate/contradictory rate is the denominator of every claim: "poisoning makes
  rules degenerate" requires the paired difference, not the poisoned rate alone.

## 6. Runner and pilot

`scripts/run_artex_v1.py` runs the grid:

- **Checkpoint after each rule.** Every attempt (first try, repair) and every per-source score
  is appended to `<run-dir>/records.jsonl` when it exists.
- **Resume.** Keys are (model, seed, technique, source, round, attempt); completed attempts
  are replayed from the records (their verdicts are recomputed, which is deterministic) and
  never re-asked. A source counts as done once its score record exists.
- **No mixed code versions.** Every record carries the git commit. Resuming under a
  different commit, or with a different fingerprint (review CSV sha256, seeds, rounds, prompt,
  repair, gate cap, benign logs and split, Chainsaw version and mapping), is refused. A dirty
  working tree is refused unless `--allow-dirty`, which marks the commit `+dirty`.
- **Crashes** are recorded as `error` records with a traceback and retried on resume; the
  summary reports total and unresolved crashes.

Before the full grid: a pilot with seed 1 for all 4 models, reporting per-status tables,
`evaluated_rules` and crashes.

## Decisions (2026-12-09)

1. Technique map: not frozen; review CSV `configs/artex/technique_map_review.csv`, low
   confidence excluded by default.
2. Independence: capture day primary; computer+day as sensitivity, both reported.
3. qwen3:14b: thinking off in the main grid, `<think>` stripped; thinking on is a separate
   later sub-experiment.
4. Benign: Win10 main (Chainsaw only for scoring); Win7 sensitivity.
5. Grid: 5 seeds, 2 rounds, fewshot with repair; pilot with 1 seed first; resumable runner.
