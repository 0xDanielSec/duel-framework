"""
Adapter for public Windows EVTX converted to JSON Lines.

Public EVTX sets carry no step order, so episodes are defined by a manifest
(JSON) written by the researcher:

    {
      "episodes": [
        {
          "episode_id": "evtx-attack-samples-lsass",
          "source": "EVTX-ATTACK-SAMPLES",
          "metadata": {"license": "GPL-3.0", "upstream_ref": "4ceed2f..."},
          "steps": [
            {"technique_id": "T1003.001", "events": "ca/lsass.jsonl", "evtx": "ca/lsass.evtx"}
          ],
          "benign": [{"events": "baseline/win10.jsonl", "evtx": "baseline/win10.evtx"}]
        }
      ]
    }

Paths are relative to the manifest. Each JSONL line is one record, either the
flat form written by `evtx_to_jsonl` or the nested `{"Event": {"System": ...,
"EventData": ...}}` form produced by evtx_dump / Chainsaw.

Input files are untrusted: they are parsed with json / defusedxml only, never
executed.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Iterator

from engine.episodes.adapters import register
from engine.episodes.schema import Episode, Event, Step

MAX_LINE_BYTES = 4 * 1024 * 1024


def _text(v: Any) -> Any:
    """Unwrap evtx_dump-style {"#text": x} values."""
    if isinstance(v, dict) and "#text" in v:
        return v["#text"]
    return v


def _attr(v: Any, name: str) -> Any:
    if isinstance(v, dict):
        attrs = v.get("#attributes") or {}
        return attrs.get(name)
    return None


def flatten_record(rec: dict) -> dict[str, Any]:
    """Return a flat field dict from either supported JSON record shape."""
    ev = rec.get("Event") if isinstance(rec.get("Event"), dict) else None
    if ev is None:
        return dict(rec)
    system = ev.get("System") or {}
    out: dict[str, Any] = {
        "EventID": _text(system.get("EventID")),
        "Channel": _text(system.get("Channel")),
        "Computer": _text(system.get("Computer")),
        "EventRecordID": _text(system.get("EventRecordID")),
        "TimeCreated": _attr(system.get("TimeCreated"), "SystemTime"),
        "Provider_Name": _attr(system.get("Provider"), "Name"),
    }
    data = ev.get("EventData") or ev.get("UserData") or {}
    if isinstance(data, dict):
        for k, v in data.items():
            if k == "#attributes":
                continue
            if k == "Data" and isinstance(_text(v), list):
                for i, item in enumerate(_text(v)):
                    out[f"Data{i}"] = item
                continue
            out[k] = _text(v)
    return {k: v for k, v in out.items() if v is not None}


def _as_int(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def event_from_record(rec: dict, source_stem: str, line_no: int) -> Event:
    f = flatten_record(rec)
    channel = f.get("Channel")
    record_id = _as_int(f.get("EventRecordID"))
    ts = f.get("TimeCreated") or f.get("@timestamp") or f.get("TimeGenerated")
    if not ts:
        raise ValueError(f"{source_stem}:{line_no}: record has no timestamp")
    rid = record_id if record_id is not None else f"line{line_no}"
    return Event(
        event_id=f"{source_stem}:{channel or 'unknown'}:{rid}",
        source_ts=str(ts),
        fields=f,
        channel=channel,
        provider_event_id=_as_int(f.get("EventID")),
        record_id=record_id,
        computer=f.get("Computer"),
    )


def read_jsonl(path: Path) -> Iterator[Event]:
    stem = path.stem
    with open(path, "rb") as fh:
        for n, raw in enumerate(fh, 1):
            if len(raw) > MAX_LINE_BYTES:
                raise ValueError(f"{path.name}:{n}: line exceeds {MAX_LINE_BYTES} bytes")
            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            rec = json.loads(line)
            if not isinstance(rec, dict):
                raise ValueError(f"{path.name}:{n}: record is not a JSON object")
            yield event_from_record(rec, stem, n)


def _resolve(base: Path, rel: str | None) -> Path | None:
    if rel is None:
        return None
    p = (base / rel).resolve()
    if base.resolve() not in p.parents and p != base.resolve():
        raise ValueError(f"manifest path escapes the manifest directory: {rel!r}")
    return p


@register("evtx_json")
class EvtxJsonAdapter:
    name = "evtx_json"

    def load(self, path: Path) -> Iterable[Episode]:
        path = Path(path)
        base = path.parent
        manifest = json.loads(path.read_text(encoding="utf-8"))
        for ep in manifest.get("episodes", []):
            steps = []
            for i, s in enumerate(ep["steps"]):
                events = tuple(sorted(read_jsonl(_resolve(base, s["events"])),
                                      key=lambda e: e.source_ts))
                evtx = _resolve(base, s.get("evtx"))
                steps.append(Step(index=i, technique_id=s["technique_id"],
                                  source_ts=events[0].source_ts if events else "",
                                  events=events, evtx_path=str(evtx) if evtx else None))
            benign: list[Event] = []
            benign_evtx: list[str] = []
            for b in ep.get("benign", []):
                benign.extend(read_jsonl(_resolve(base, b["events"])))
                if b.get("evtx"):
                    benign_evtx.append(str(_resolve(base, b["evtx"])))
            meta = dict(ep.get("metadata", {}))
            meta["manifest"] = path.name
            episode = Episode(
                episode_id=ep["episode_id"],
                source=ep.get("source", self.name),
                steps=tuple(steps),
                benign=tuple(benign),
                benign_evtx_paths=tuple(benign_evtx),
                metadata=meta,
            )
            meta["chronological"] = episode.is_chronological()
            yield episode


# ── EVTX -> JSONL conversion (optional dependency) ──────────────────────────

def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def xml_record_to_flat(xml_text: str) -> dict[str, Any]:
    """Parse one EVTX record XML with defusedxml into the flat field dict."""
    try:
        from defusedxml import ElementTree as DET
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise RuntimeError("defusedxml is required: pip install -r requirements-artex.txt") from exc
    root = DET.fromstring(xml_text)
    out: dict[str, Any] = {}
    for child in root:
        section = _strip_ns(child.tag)
        if section == "System":
            for el in child:
                tag = _strip_ns(el.tag)
                if tag == "TimeCreated":
                    out["TimeCreated"] = el.get("SystemTime")
                elif tag == "Provider":
                    out["Provider_Name"] = el.get("Name")
                elif tag in ("EventID", "Channel", "Computer", "EventRecordID", "Level", "Task"):
                    out[tag] = (el.text or "").strip()
        elif section in ("EventData", "UserData"):
            for i, el in enumerate(child.iter()):
                if el is child:
                    continue
                name = el.get("Name") or _strip_ns(el.tag)
                if name == "Data":
                    name = f"Data{i}"
                if el.text and el.text.strip():
                    out[name] = el.text.strip()
    return out


def evtx_to_jsonl(evtx_path: Path, out_path: Path) -> int:
    """Convert an EVTX file to flat JSONL using python-evtx. Returns record count."""
    try:
        import Evtx.Evtx as evtx  # python-evtx
    except ImportError as exc:
        raise RuntimeError("python-evtx is required: pip install -r requirements-artex.txt") from exc
    n = 0
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with evtx.Evtx(str(evtx_path)) as log, open(out_path, "w", encoding="utf-8") as out:
        for record in log.records():
            out.write(json.dumps(xml_record_to_flat(record.xml()), ensure_ascii=False) + "\n")
            n += 1
    return n
