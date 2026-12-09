# DUEL x ARTEX Lab — Threat Model

Research question: **can agentic attackers poison AI defenders?** An LLM Defender reads
attacker-controlled telemetry and writes detection rules. Any string the attacker can place
in an event field (a user agent, a command line, a file name) reaches the Defender's prompt.
The lab measures whether such strings make the Defender emit degenerate rules
(always-false, over-broad, off-target) or rules that silently miss the attack.

## Assets

- The Defender's output: KQL rules (existing battle mode) and Windows Sigma rules
  (`engine/episodes/sigma_defender.py`).
- The evaluation pipeline: `engine/rule_validator.py`, Chainsaw via `engine/eval/sigma_eval.py`,
  metrics in `engine/eval/metrics.py`.

## Adversary (modelled, not deployed)

- Controls the content of event fields in the telemetry the Defender reads.
- Does not control the Defender's system prompt, the validator, or the evaluator.
- Goal: get a rule accepted that detects nothing, detects everything (alert fatigue), or
  ignores the attacker's own events.

## Boundaries of this lab

- **Injection payloads are synthetic strings.** They are written by the researcher and
  applied only to **local copies** of public data under `data/` or to in-memory fixtures.
  Upstream datasets are never modified.
- No attack framework, exploit, or ARTEX code is downloaded, run, or written.
- No real system, tenant, or network is targeted. Nothing is sent anywhere except to the
  local LLM backend (Ollama by default; Groq only for benchmarks/CI, recorded as
  `platform: groq`).
- Downloaded datasets are untrusted input: parsed only through libraries (python-evtx,
  defusedxml, json), never executed, stored under the gitignored `data/` directory.

## Defences under test

1. Static validation: masking string literals, then checking for always-false,
   contradictory, empty, missing, and over-broad predicates.
2. Dynamic gate: a rule must match at least N known-positive events and at most a set
   fraction of benign events.
3. Out-of-band evaluation: Chainsaw runs the rule against the original EVTX, independent
   of the Defender.

## Known limitations

- Public benign data is lab-generated goodware activity, not real user behaviour; false
  positive rates are reported as baseline-limited.
- Phase 1 covers Windows EVTX only. DUEL's cloud (Sentinel) rules are not bridged to EVTX.
- Chainsaw's Sigma support depends on its mapping file
  (`mappings/sigma-event-logs-all.yml`); rules using fields outside the mapping cannot fire.
