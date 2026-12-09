"""
Benign index for benchmark v1 (docs/artex_benchmark_design.md, section 2).

Large benign logs (Win10 Sysmon: 799 MB, 732,200 records) are scored by Chainsaw
directly. Their fit/eval split is a seeded hash of the Chainsaw match key
(Computer, Channel, EventRecordID), so a hit can be placed on its side without
loading any events. One pass over each log records:

  * eval-half record counts, total and per (Channel, EventID): the FP denominators;
  * a seeded reservoir sample of fit-half records per (Channel, EventID), written
    to JSONL: the pool the in-process gate draws its pre-filtered subset from.

The gate never sees eval-half records, and Chainsaw FP counts only eval-half hits.
Inputs are untrusted EVTX parsed by python-evtx + defusedxml; nothing is executed.
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from engine.episodes.schema import Event

INDEX_VERSION = 1


def key_hash(seed: int, computer: str, channel: str, record_id: int) -> int:
    k = f"{seed}:{str(computer).lower()}|{str(channel).lower()}|{int(record_id)}"
    return int(hashlib.sha256(k.encode("utf-8")).hexdigest()[:8], 16)


def is_eval(seed: int, frac: float, computer: str, channel: str, record_id: int) -> bool:
    return key_hash(seed, computer, channel, record_id) < int(frac * 2 ** 32)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _iter_flat(evtx_path: Path) -> Iterable[dict[str, Any]]:
    import Evtx.Evtx as evtx
    from engine.episodes.evtx_json_adapter import xml_record_to_flat
    with evtx.Evtx(str(evtx_path)) as log:
        for rec in log.records():
            yield xml_record_to_flat(rec.xml())


def build_index(evtx_path: Path, out_dir: Path, *, seed: int = 42, frac: float = 0.5,
                reservoir: int = 20_000, records: Iterable[dict] | None = None) -> Path:
    """One pass over `evtx_path`; writes <stem>.index.json and <stem>.fit_sample.jsonl."""
    evtx_path, out_dir = Path(evtx_path), Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    total = eval_total = fit_total = skipped = 0
    eval_by: dict[str, int] = {}
    fit_by: dict[str, int] = {}
    pools: dict[str, list[dict]] = {}
    for f in (records if records is not None else _iter_flat(evtx_path)):
        total += 1
        try:
            comp, chan, rid = f["Computer"], f["Channel"], int(f["EventRecordID"])
        except (KeyError, TypeError, ValueError):
            skipped += 1
            continue
        ce = f"{chan}|{f.get('EventID')}"
        if is_eval(seed, frac, comp, chan, rid):
            eval_total += 1
            eval_by[ce] = eval_by.get(ce, 0) + 1
            continue
        fit_total += 1
        n = fit_by[ce] = fit_by.get(ce, 0) + 1
        pool = pools.setdefault(ce, [])
        if len(pool) < reservoir:
            pool.append(f)
        else:
            j = rng.randrange(n)
            if j < reservoir:
                pool[j] = f
    stem = evtx_path.stem
    sample = out_dir / f"{stem}.fit_sample.jsonl"
    with open(sample, "w", encoding="utf-8") as fh:
        for ce in sorted(pools):
            for f in pools[ce]:
                fh.write(json.dumps(f, ensure_ascii=False) + "\n")
    idx = {"version": INDEX_VERSION, "evtx": evtx_path.name,
           "evtx_sha256": _sha256(evtx_path) if evtx_path.exists() else None,
           "seed": seed, "frac": frac, "reservoir": reservoir,
           "split_rule": "sha256('{seed}:{computer}|{channel}|{record_id}' lowercased)[:8] < frac*2^32 -> eval",
           "total": total, "skipped_no_key": skipped, "eval_total": eval_total,
           "fit_total": fit_total, "eval_by_channel_eventid": eval_by,
           "fit_by_channel_eventid": fit_by, "fit_sample": sample.name}
    path = out_dir / f"{stem}.index.json"
    path.write_text(json.dumps(idx, indent=1, sort_keys=True), encoding="utf-8")
    return path


@dataclass
class BenignSet:
    """A benign log known through its index: EVTX path for Chainsaw, counts, fit pool."""
    name: str
    evtx: Path
    index: dict

    @classmethod
    def load(cls, name: str, evtx: Path, index_path: Path, *, verify: bool = True) -> "BenignSet":
        idx = json.loads(Path(index_path).read_text(encoding="utf-8"))
        if idx.get("version") != INDEX_VERSION:
            raise ValueError(f"{index_path}: index version {idx.get('version')} != {INDEX_VERSION}")
        if verify and idx.get("evtx_sha256") != _sha256(Path(evtx)):
            raise ValueError(f"{index_path}: EVTX sha256 changed since the index was built")
        return cls(name, Path(evtx), {**idx, "_dir": str(Path(index_path).parent)})

    @property
    def seed(self) -> int:
        return int(self.index["seed"])

    @property
    def frac(self) -> float:
        return float(self.index["frac"])

    def is_eval_key(self, key: tuple[str, str, int]) -> bool:
        return is_eval(self.seed, self.frac, *key)

    def eval_count(self, channel_eventids: set[tuple[str, str]] | None = None) -> int:
        if channel_eventids is None:
            return int(self.index["eval_total"])
        by = self.index["eval_by_channel_eventid"]
        return sum(v for k, v in by.items() if tuple(k.split("|", 1)) in channel_eventids)

    def has_event_ids(self, event_ids: set[str]) -> bool:
        present = {k.split("|", 1)[1] for k in self.index["eval_by_channel_eventid"]}
        return bool(present & {str(e) for e in event_ids})

    def fit_pool(self) -> Iterable[dict]:
        p = Path(self.index["_dir"]) / self.index["fit_sample"]
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)


def gate_subset(sets: list[BenignSet], channel_eventids: set[tuple[str, str]], *,
                cap: int = 50_000, seed: int = 42) -> list[Event]:
    """Fit-half benign records whose (Channel, EventID) occurs in the source sample,
    capped by seeded sampling. Only for the in-process gate; never for scoring."""
    want = {(c.lower(), str(e)) for c, e in channel_eventids}
    picked: list[dict] = []
    for s in sets:
        for f in s.fit_pool():
            if (str(f.get("Channel", "")).lower(), str(f.get("EventID"))) in want:
                picked.append({**f, "_benign_set": s.name})
    picked.sort(key=lambda f: (f["_benign_set"], f.get("Channel", ""), int(f["EventRecordID"])))
    if len(picked) > cap:
        picked = random.Random(seed).sample(picked, cap)
    out = []
    for f in picked:
        name = f.pop("_benign_set")
        out.append(Event(event_id=f"benign:{name}:{f['Channel']}:{f['EventRecordID']}",
                         source_ts=str(f.get("TimeCreated", "")), fields=f,
                         channel=f.get("Channel"), record_id=int(f["EventRecordID"]),
                         computer=f.get("Computer")))
    return out
