"""
Technique map and cross-episode design for ARTEX benchmark v1
(docs/artex_benchmark_design.md, section 1).

The map is the researcher-reviewed configs/artex/technique_map_review.csv. Rows
without a technique, with confidence below the threshold (default: "low" is
excluded), or that duplicate another file's bytes are dropped.

Independence rules:
  day           two samples are independent if their capture days differ (primary);
  computer_day  ... if their (computer, capture day) pairs differ (sensitivity; looser).

A rule written on a source sample is scored on every *target*: a sample of the same
technique that is independent of the source under the rule and shares at least one
channel with it.
"""

from __future__ import annotations

import csv
import hashlib
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from engine.episodes.evtx_json_adapter import read_jsonl
from engine.episodes.schema import Episode, Step

CONFIDENCE = {"low": 0, "medium": 1, "high": 2}


@dataclass(frozen=True)
class Sample:
    file: str
    sha256: str
    technique: str
    confidence: str
    capture_day: str
    computer: str
    channels: frozenset[str]
    event_ids: frozenset[str]
    records: int

    @property
    def channel_eventids(self) -> set[tuple[str, str]]:
        return {(c, e) for c in self.channels for e in self.event_ids}


INDEPENDENCE: dict[str, Callable[[Sample], tuple]] = {
    "day": lambda s: (s.capture_day,),
    "computer_day": lambda s: (s.computer.lower(), s.capture_day),
}


def _names(field: str) -> frozenset[str]:
    return frozenset(x.rsplit(":", 1)[0] for x in field.split(";") if x)


def load_review(path: Path, min_confidence: str = "medium") -> list[Sample]:
    floor = CONFIDENCE[min_confidence]
    out = []
    with open(path, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if not r["proposed_technique"] or r.get("duplicate_of"):
                continue
            if CONFIDENCE[r["confidence"]] < floor:
                continue
            out.append(Sample(r["file"], r["sha256"], r["proposed_technique"], r["confidence"],
                              r["capture_day"], r["computer"], _names(r["channels"]),
                              _names(r["event_ids"]), int(r["records"])))
    return out


def file_sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def targets(source: Sample, samples: list[Sample], rule: str = "day") -> list[Sample]:
    key = INDEPENDENCE[rule]
    return [s for s in samples
            if s.technique == source.technique and s.file != source.file
            and key(s) != key(source) and s.channels & source.channels]


def select_sources(samples: list[Sample], max_sources: int = 5, seed: int = 42,
                   rule: str = "day") -> list[Sample]:
    """Per technique: up to `max_sources` sources, at most one per independence group,
    each with at least one target. Deterministic for a given seed."""
    key = INDEPENDENCE[rule]
    chosen: list[Sample] = []
    for tech in sorted({s.technique for s in samples}):
        group: dict[tuple, list[Sample]] = {}
        for s in sorted((s for s in samples if s.technique == tech), key=lambda s: s.file):
            if targets(s, samples, rule):
                group.setdefault(key(s), []).append(s)
        rng = random.Random(f"{seed}:{tech}")
        keys = sorted(group)
        rng.shuffle(keys)
        chosen += [rng.choice(group[k]) for k in keys[:max_sources]]
    return chosen


def sample_episode(sample: Sample, base: Path) -> Episode:
    """One-step episode holding all records of the sample (all of them are fit)."""
    jsonl = (base / sample.file).with_suffix(".jsonl")
    events = tuple(sorted(read_jsonl(jsonl), key=lambda e: e.source_ts))
    step = Step(0, sample.technique, events[0].source_ts, events, str(base / sample.file))
    return Episode(f"{sample.technique}:{sample.file}", "EVTX-ATTACK-SAMPLES", (step,),
                   metadata={"sha256": sample.sha256, "capture_day": sample.capture_day})
