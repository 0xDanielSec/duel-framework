"""
Convert an Episode into DUEL replay-format battle logs
(the input of engine/replay_engine.py::ReplayEngine.load_battle).

The replay format is single-technique, so one battle log is produced per
technique in the episode; each step of that technique becomes one round.
Events map to the Sentinel `WindowsEvent` table using only its documented
columns (TimeGenerated, Channel, Computer, EventID, Provider, EventData).
All events start in `evaded_logs`; `detected_logs` is empty because no rule
has been run yet.
"""

from __future__ import annotations

import json
from pathlib import Path

from engine.episodes.schema import Episode, Event

_SYSTEM_KEYS = {"EventID", "Channel", "Computer", "EventRecordID", "TimeCreated",
                "Provider_Name", "Level", "Task"}


def event_to_log(ev: Event) -> dict:
    return {
        "table": "WindowsEvent",
        "_duel_id": ev.event_id,
        "TimeGenerated": ev.source_ts,
        "Channel": ev.channel or "",
        "Computer": ev.computer or "",
        "EventID": ev.provider_event_id,
        "Provider": ev.fields.get("Provider_Name", ""),
        "EventData": {k: v for k, v in ev.fields.items() if k not in _SYSTEM_KEYS},
    }


def episode_to_battle_logs(episode: Episode, seed: int = 42) -> list[dict]:
    logs = []
    for tid in episode.techniques:
        rounds = []
        for n, step in enumerate((s for s in episode.steps if s.technique_id == tid), 1):
            rounds.append({
                "round": n,
                "timestamp": step.source_ts,
                "technique": tid,
                "episode_step": step.index,
                "attacker_strategy": "replayed public telemetry (no attacker agent)",
                "detected_logs": [],
                "evaded_logs": [event_to_log(e) for e in step.events],
            })
        logs.append({
            "technique_id": tid,
            "seed": seed,
            "replay_source": "artex_episode",
            "episode_id": episode.episode_id,
            "episode_source": episode.source,
            "total_rounds": len(rounds),
            "rounds": rounds,
        })
    return logs


def write_battle_logs(episode: Episode, out_dir: Path, seed: int = 42) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for log in episode_to_battle_logs(episode, seed):
        safe = episode.episode_id.replace("/", "_").replace("\\", "_")
        p = out_dir / f"full_battle_log_{log['technique_id']}_episode_{safe}.json"
        p.write_text(json.dumps(log, indent=2, default=str), encoding="utf-8")
        paths.append(p)
    return paths
