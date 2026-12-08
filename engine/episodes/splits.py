"""Episode-level train/test splits. Whole episodes go to one side, never events."""

from __future__ import annotations

import random

from engine.episodes.schema import Episode


class LeakageError(ValueError):
    pass


def _footprint(ep: Episode) -> tuple[set[str], set[str]]:
    ids = {e.event_id for e in ep.attack_events()} | {e.event_id for e in ep.benign}
    files = {s.evtx_path for s in ep.steps if s.evtx_path}
    return ids, files


def check_no_leakage(train: list[Episode], test: list[Episode]) -> None:
    tr_ids, tr_files, te_ids, te_files = set(), set(), set(), set()
    for ep in train:
        i, f = _footprint(ep)
        tr_ids |= i
        tr_files |= f
    for ep in test:
        i, f = _footprint(ep)
        te_ids |= i
        te_files |= f
    if {e.episode_id for e in train} & {e.episode_id for e in test}:
        raise LeakageError("episode in both splits")
    if tr_ids & te_ids:
        raise LeakageError(f"events in both splits: {sorted(tr_ids & te_ids)[:3]}")
    if tr_files & te_files:
        raise LeakageError(f"attack EVTX files in both splits: {sorted(tr_files & te_files)[:3]}")


def split_episodes(episodes: list[Episode], test_frac: float = 0.2,
                   seed: int = 42) -> tuple[list[Episode], list[Episode]]:
    if not 0 < test_frac < 1:
        raise ValueError("test_frac must be in (0, 1)")
    ids = [e.episode_id for e in episodes]
    if len(set(ids)) != len(ids):
        raise LeakageError("duplicate episode ids")
    ordered = sorted(episodes, key=lambda e: e.episode_id)
    random.Random(seed).shuffle(ordered)
    n_test = max(1, round(test_frac * len(ordered))) if len(ordered) >= 2 else 0
    test, train = ordered[:n_test], ordered[n_test:]
    check_no_leakage(train, test)
    return train, test
