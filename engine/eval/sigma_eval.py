"""
Sigma evaluation against EVTX through Chainsaw (subprocess, no shell).

Chainsaw is NOT downloaded or installed by DUEL. Install it manually:

  1. Download a release asset from https://github.com/WithSecureLabs/chainsaw/releases
     (e.g. chainsaw_x86_64-pc-windows-msvc.zip, or chainsaw_all_platforms+rules.zip,
     which also contains the mappings/ directory).
  2. Verify it (PowerShell):  Get-FileHash .\\chainsaw_x86_64-pc-windows-msvc.zip -Algorithm SHA256
     and compare with the sha256 digest GitHub shows for the asset.
  3. Extract, then put chainsaw on PATH or set  $env:CHAINSAW_PATH = "C:\\tools\\chainsaw\\chainsaw.exe"
  4. Point to the shipped Sigma mapping:  $env:CHAINSAW_MAPPING = "C:\\tools\\chainsaw\\mappings\\sigma-event-logs-all.yml"

Each rule is evaluated in its own Chainsaw run so hits are attributed to one
rule without relying on titles. Hits are mapped back to episode events by
(Computer, Channel, EventRecordID). Chainsaw's version and the mapping
file's sha256 are recorded in every result.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from engine.episodes.evtx_json_adapter import flatten_record
from engine.episodes.schema import Episode, Event
from engine.rule_validator import RuleVerdict

DEFAULT_MAPPING_NAME = "sigma-event-logs-all.yml"
INSTALL_HINT = (
    "Chainsaw is not installed. Download a release from "
    "https://github.com/WithSecureLabs/chainsaw/releases, verify its SHA256 with Get-FileHash, "
    "extract it, and put chainsaw on PATH or set CHAINSAW_PATH. DUEL never downloads binaries."
)

Runner = Callable[..., subprocess.CompletedProcess]


class ChainsawNotInstalled(RuntimeError):
    pass


class ChainsawError(RuntimeError):
    pass


# Verified with Chainsaw 2.18.1: a Sigma rule without `description` is dropped at load
# time ("No valid detection rules were found", exit 1). Other metadata
# (id, status, author, date, level) is optional.
CHAINSAW_REQUIRED_FIELDS = ("title", "description", "logsource", "detection")


def chainsaw_compat_problems(rule_yaml: str) -> list[str]:
    import yaml
    try:
        rule = yaml.safe_load(rule_yaml)
    except yaml.YAMLError:
        return ["rule is not valid YAML"]
    if not isinstance(rule, dict):
        return ["rule is not a YAML mapping"]
    return [f"missing required field '{f}'" for f in CHAINSAW_REQUIRED_FIELDS if not rule.get(f)]


def find_chainsaw(explicit: str | None = None) -> str:
    cand = explicit or os.environ.get("CHAINSAW_PATH") or shutil.which("chainsaw")
    if not cand or not Path(cand).is_file():
        raise ChainsawNotInstalled(INSTALL_HINT)
    return str(cand)


def find_mapping(explicit: str | None = None) -> Path:
    cand = explicit or os.environ.get("CHAINSAW_MAPPING")
    if not cand:
        raise ChainsawError(
            f"No Chainsaw mapping file given. Pass --mapping or set CHAINSAW_MAPPING to the "
            f"{DEFAULT_MAPPING_NAME} shipped in Chainsaw's mappings/ directory.")
    p = Path(cand)
    if not p.is_file():
        raise ChainsawError(f"Chainsaw mapping file not found: {p}")
    return p


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def chainsaw_version(binary: str, runner: Runner = subprocess.run) -> str:
    cp = runner([binary, "--version"], capture_output=True, text=True, timeout=30, check=False)
    return (cp.stdout or cp.stderr or "").strip() or "unknown"


def parse_chainsaw_json(stdout: str) -> list[dict]:
    """Parse `chainsaw hunt --json` output into a list of detection objects."""
    text = (stdout or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("[")
        if start < 0:
            raise ChainsawError("Chainsaw output is not JSON")
        data = json.loads(text[start:])
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise ChainsawError("unexpected Chainsaw JSON root")
    return data


def hit_documents(det: dict) -> list[dict]:
    """Event documents for an individual or aggregate detection."""
    docs = det.get("documents") if det.get("kind") == "aggregate" else [det.get("document")]
    return [d for d in (docs or []) if isinstance(d, dict)]


def document_key(doc: dict) -> tuple[str, str, int] | None:
    data = doc.get("data") if isinstance(doc.get("data"), dict) else doc
    f = flatten_record(data)
    try:
        return (str(f["Computer"]).lower(), str(f["Channel"]).lower(), int(f["EventRecordID"]))
    except (KeyError, TypeError, ValueError):
        return None


@dataclass
class EvalResult:
    status: str  # "evaluated" | "rejected_by_validator" | "chainsaw_incompatible"
    episode_id: str
    rule_sha256: str
    chainsaw_version: str | None = None
    mapping_path: str | None = None
    mapping_sha256: str | None = None
    per_event: dict[str, bool] = field(default_factory=dict)
    per_step: list[dict] = field(default_factory=list)
    benign_total: int = 0
    benign_hits: int = 0
    benign_fp_rate: float | None = None
    unmapped_hits: int = 0
    ignored_hits: int = 0  # hits on fit-side events: excluded from every rate
    reasons: list[str] = field(default_factory=list)

    @property
    def detection_rate(self) -> float | None:
        if not self.per_event:
            return None
        attack = [v for k, v in self.per_event.items()]
        return sum(attack) / len(attack)

    @property
    def step_detection_rate(self) -> float | None:
        if not self.per_step:
            return None
        return sum(s["detected"] for s in self.per_step) / len(self.per_step)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["detection_rate"] = self.detection_rate
        d["step_detection_rate"] = self.step_detection_rate
        return d


def _index(events: list[Event]) -> dict[tuple, Event]:
    idx: dict[tuple, Event] = {}
    for e in events:
        k = e.match_key
        if k is not None:
            idx[k] = e
    return idx


def evaluate_rule(rule_yaml: str, episode: Episode, *, binary: str | None = None,
                  mapping: str | None = None, verdict: RuleVerdict | None = None,
                  runner: Runner = subprocess.run, timeout: int = 600,
                  ignore_events: list[Event] | tuple[Event, ...] = ()) -> EvalResult:
    """Score `rule_yaml` on the attack and benign events of `episode`.

    Chainsaw hunts whole EVTX files, so it also sees records the caller holds out
    of scoring (the fit side of an event-level holdout). Pass those as
    `ignore_events`: their hits are counted in `ignored_hits` and nowhere else.
    """
    rule_hash = hashlib.sha256(rule_yaml.encode("utf-8")).hexdigest()
    if verdict is not None and not verdict.passed:
        return EvalResult(status="rejected_by_validator", episode_id=episode.episode_id,
                          rule_sha256=rule_hash, reasons=list(verdict.reasons))

    compat = chainsaw_compat_problems(rule_yaml)
    if compat:
        return EvalResult(status="chainsaw_incompatible", episode_id=episode.episode_id,
                          rule_sha256=rule_hash, reasons=compat)

    exe = find_chainsaw(binary)
    mp = find_mapping(mapping)
    attack_events = episode.attack_events()
    attack_idx, benign_idx = _index(attack_events), _index(list(episode.benign))
    clash = set(attack_idx) & set(benign_idx)
    if clash:
        raise ChainsawError(f"attack and benign events share match keys: {sorted(clash)[:3]}")
    ignore_keys = set(_index(list(ignore_events)))
    if ignore_keys & (set(attack_idx) | set(benign_idx)):
        raise ChainsawError("an ignored (fit-side) event is also scored")
    missing = [e.event_id for e in attack_events if e.match_key is None]

    evtx = [s.evtx_path for s in episode.steps if s.evtx_path] + list(episode.benign_evtx_paths)
    evtx = list(dict.fromkeys(evtx))
    if not evtx:
        raise ChainsawError(f"episode {episode.episode_id} has no EVTX paths to hunt")

    with tempfile.TemporaryDirectory(prefix="duel_sigma_") as tmp:
        rule_dir = Path(tmp) / "rules"
        rule_dir.mkdir()
        (rule_dir / "rule.yml").write_text(rule_yaml, encoding="utf-8")
        cmd = [exe, "hunt", *evtx, "-s", str(rule_dir), "--mapping", str(mp), "--json"]
        cp = runner(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if cp.returncode != 0 and "No valid detection rules" in (cp.stderr or ""):
        raise ChainsawError("Chainsaw rejected the rule at load time (no valid detection rules); "
                            "check required fields and supported modifiers")
    if cp.returncode != 0:
        tail = (cp.stderr or "").strip().splitlines()[-3:]
        raise ChainsawError(f"chainsaw exited {cp.returncode}: {' | '.join(tail)}")

    hit_keys: set[tuple] = set()
    unmapped = ignored = 0
    for det in parse_chainsaw_json(cp.stdout):
        for doc in hit_documents(det):
            k = document_key(doc)
            if k in attack_idx or k in benign_idx:
                hit_keys.add(k)
            elif k in ignore_keys:
                ignored += 1
            else:
                unmapped += 1

    res = EvalResult(status="evaluated", episode_id=episode.episode_id, rule_sha256=rule_hash,
                     chainsaw_version=chainsaw_version(exe, runner), mapping_path=str(mp),
                     mapping_sha256=sha256_file(mp), unmapped_hits=unmapped,
                     ignored_hits=ignored)
    for e in attack_events:
        res.per_event[e.event_id] = e.match_key in hit_keys if e.match_key else False
    for s in episode.steps:
        hits = sum(res.per_event[e.event_id] for e in s.events)
        res.per_step.append({"index": s.index, "technique_id": s.technique_id,
                             "events": len(s.events), "events_detected": hits,
                             "detected": hits > 0})
    res.benign_total = len(episode.benign)
    res.benign_hits = sum(1 for k in benign_idx if k in hit_keys)
    res.benign_fp_rate = res.benign_hits / res.benign_total if res.benign_total else None
    if not res.benign_total:
        res.reasons.append("no benign events: false-positive rate not measured")
    if missing:
        res.reasons.append(f"{len(missing)} attack event(s) lack Computer/Channel/EventRecordID "
                           "and cannot be matched to Chainsaw hits")
    if unmapped:
        res.reasons.append(f"{unmapped} Chainsaw hit(s) did not map to a labelled event")
    return res
