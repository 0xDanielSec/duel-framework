"""
Adapter interface: anything that turns a dataset on disk into Episodes.

A future ARTEX adapter (ELK JSON + agent transcripts) implements the same
protocol and registers itself; transcript references belong in
Episode.metadata, not in events.
"""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Iterable, Protocol, runtime_checkable

from engine.episodes.schema import Episode


@runtime_checkable
class EpisodeAdapter(Protocol):
    name: str

    def load(self, path: Path) -> Iterable[Episode]:
        ...


_REGISTRY: dict[str, Callable[[], EpisodeAdapter]] = {}


def register(name: str):
    def deco(factory):
        _REGISTRY[name] = factory
        return factory
    return deco


def get_adapter(name: str) -> EpisodeAdapter:
    if name not in _REGISTRY:
        raise KeyError(f"unknown adapter {name!r}; known: {sorted(_REGISTRY)}")
    return _REGISTRY[name]()


def available() -> list[str]:
    return sorted(_REGISTRY)
