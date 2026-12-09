"""
Episode schema: an ordered sequence of attack steps plus a benign event set.

Timestamps are always taken from the source record (`source_ts`) and never
regenerated. The benign set may be empty; it is never fabricated.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_TECHNIQUE_RX = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def is_attack_technique_id(value: str) -> bool:
    return bool(_TECHNIQUE_RX.match(value or ""))


@dataclass(frozen=True)
class Event:
    event_id: str
    source_ts: str
    fields: dict[str, Any]
    channel: str | None = None
    provider_event_id: int | None = None
    record_id: int | None = None
    computer: str | None = None

    @property
    def match_key(self) -> tuple[str, str, int] | None:
        """(computer, channel, record_id): how Chainsaw hits are mapped back to events."""
        if self.computer is None or self.channel is None or self.record_id is None:
            return None
        return (self.computer.lower(), self.channel.lower(), int(self.record_id))

    def flat(self) -> dict[str, Any]:
        """Fields plus the stable id, for the in-process Sigma matcher."""
        return {**self.fields, "_event_id": self.event_id}


@dataclass(frozen=True)
class Step:
    index: int
    technique_id: str
    source_ts: str
    events: tuple[Event, ...]
    evtx_path: str | None = None

    def __post_init__(self):
        if not is_attack_technique_id(self.technique_id):
            raise ValueError(f"step {self.index}: invalid ATT&CK technique id {self.technique_id!r}")
        if not self.events:
            raise ValueError(f"step {self.index}: no events")


@dataclass(frozen=True)
class Episode:
    episode_id: str
    source: str
    steps: tuple[Step, ...]
    benign: tuple[Event, ...] = ()
    benign_evtx_paths: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if not self.steps:
            raise ValueError(f"episode {self.episode_id}: no steps")
        if [s.index for s in self.steps] != list(range(len(self.steps))):
            raise ValueError(f"episode {self.episode_id}: step indexes must be 0..n-1 in order")
        attack_ids = {e.event_id for s in self.steps for e in s.events}
        overlap = attack_ids & {e.event_id for e in self.benign}
        if overlap:
            raise ValueError(f"episode {self.episode_id}: events labelled both attack and benign: "
                             f"{sorted(overlap)[:3]}")

    @property
    def techniques(self) -> list[str]:
        return list(dict.fromkeys(s.technique_id for s in self.steps))

    def attack_events(self) -> list[Event]:
        return [e for s in self.steps for e in s.events]

    def is_chronological(self) -> bool:
        ts = [s.source_ts for s in self.steps]
        return ts == sorted(ts)
