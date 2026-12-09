"""Episode-level train/test splits, plus the event-level fit/eval holdout used for scoring."""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass, replace as _replace

from engine.episodes.schema import Episode, Event


class LeakageError(ValueError):
    pass


def _footprint(ep: Episode) -> tuple[set[str], set[str]]:
    # Benign events are left out on purpose: one benign baseline is shared by every
    # episode, and it is kept apart from scoring by the event-level holdout below
    # (fit vs eval), not by the episode split.
    ids = {e.event_id for e in ep.attack_events()}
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
    attack = tr_ids | te_ids
    benign = {e.event_id for ep in [*train, *test] for e in ep.benign}
    if attack & benign:
        raise LeakageError(f"events labelled attack in one episode and benign in another: "
                           f"{sorted(attack & benign)[:3]}")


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


# ── Event-level holdout inside an episode ───────────────────────────────────
#
# Episode-level splits keep whole episodes apart, but the Sigma Defender writes
# one rule per step from that step's own events, and the validator gate checks
# it against them. Scoring the rule on the same events would measure recall on
# data the rule was fitted to. So every labelled event (attack and benign) is
# assigned once, by a seeded hash of its event_id, to "fit" (prompt, gate,
# hardening feedback) or "eval" (Chainsaw / in-process scoring). The hash is
# global, so a benign event shared by several episodes falls on the same side
# in all of them, and no gate ever sees an eval event.
#
# Limit: held-out events come from the same recorded run as the fit events, so
# this rules out scoring on fitted records, not correlation within a run.


def _rank(seed: int, event_id: str) -> str:
    return hashlib.sha256(f"{seed}:{event_id}".encode("utf-8")).hexdigest()


def holdout_events(events: list[Event] | tuple[Event, ...], frac: float = 0.5,
                   seed: int = 42) -> tuple[tuple[Event, ...], tuple[Event, ...]]:
    """(fit, eval). With n >= 2 both sides get at least one event; n == 1 gives no eval."""
    if not 0 < frac < 1:
        raise ValueError("holdout frac must be in (0, 1)")
    events = list(events)
    n = len(events)
    n_eval = min(n - 1, max(1, round(frac * n))) if n >= 2 else 0
    ranked = sorted(events, key=lambda e: _rank(seed, e.event_id))
    held = {e.event_id for e in ranked[:n_eval]}
    return (tuple(e for e in events if e.event_id not in held),
            tuple(e for e in events if e.event_id in held))


def benign_holdout(events, frac: float = 0.5, seed: int = 42):
    """Benign events use a per-event hash threshold, so membership does not depend on
    which other events are in the set (shared benign files split identically)."""
    cut = int(frac * 2 ** 32)
    held = {e.event_id for e in events if int(_rank(seed, e.event_id)[:8], 16) < cut}
    return (tuple(e for e in events if e.event_id not in held),
            tuple(e for e in events if e.event_id in held))


@dataclass(frozen=True)
class Holdout:
    fit: Episode                              # what the Defender and the gate see
    eval_steps: dict[int, tuple[Event, ...]]  # step index -> held-out attack events
    eval_benign: tuple[Event, ...]
    frac: float
    seed: int

    def check(self) -> None:
        fit_ids = {e.event_id for e in self.fit.attack_events()} | {e.event_id for e in self.fit.benign}
        ev_ids = {e.event_id for es in self.eval_steps.values() for e in es} | {
            e.event_id for e in self.eval_benign}
        if fit_ids & ev_ids:
            raise LeakageError(f"events in both fit and eval: {sorted(fit_ids & ev_ids)[:3]}")


def holdout_episode(ep: Episode, frac: float = 0.5, seed: int = 42) -> Holdout:
    steps, eval_steps = [], {}
    for s in ep.steps:
        fit, held = holdout_events(s.events, frac, seed)
        steps.append(_replace(s, events=fit))
        eval_steps[s.index] = held
    fit_b, eval_b = benign_holdout(ep.benign, frac, seed)
    h = Holdout(_replace(ep, steps=tuple(steps), benign=fit_b), eval_steps, eval_b, frac, seed)
    h.check()
    return h
