"""
One-time data preparation for ARTEX benchmark v1 (docs/artex_benchmark_design.md).

  1. Convert every EVTX-ATTACK-SAMPLES file to JSONL next to it (python-evtx + defusedxml).
  2. Build benign indexes (key-hash fit/eval split, eval counts, fit reservoir) for
     the Win10 (main) and Win7 (sensitivity) evtx-baseline logs.

Fetch first (PowerShell):
    python scripts\\fetch_public_evtx.py --source evtx-attack-samples
    python scripts\\fetch_public_evtx.py --source evtx-baseline-win10
    python scripts\\fetch_public_evtx.py --source evtx-baseline
    python scripts\\prepare_artex_v1.py
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engine.episodes.evtx_json_adapter import evtx_to_jsonl  # noqa: E402
from engine.eval.benign_index import build_index  # noqa: E402

DATA = ROOT / "data" / "public_evtx"
ATTACK = DATA / "evtx-attack-samples"
INDEX_DIR = DATA / "benign_index"
BENIGN_SETS = {
    "win10": DATA / "evtx-baseline-win10",
    "win7": DATA / "evtx-baseline",
}
LOGS = ("Security.evtx", "Microsoft-Windows-Sysmon%4Operational.evtx")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--frac", type=float, default=0.5)
    p.add_argument("--reservoir", type=int, default=20_000)
    p.add_argument("--only", choices=["attack", "benign"], default=None)
    args = p.parse_args(argv)
    if args.only in (None, "attack"):
        n = 0
        for evtx in sorted(ATTACK.rglob("*.evtx")):
            out = evtx.with_suffix(".jsonl")
            if not out.exists():
                evtx_to_jsonl(evtx, out)
                n += 1
        print(f"attack: converted {n} file(s)", flush=True)
    if args.only in (None, "benign"):
        for name, d in BENIGN_SETS.items():
            for log in LOGS:
                t = time.time()
                idx = build_index(d / log, INDEX_DIR / name, seed=args.seed, frac=args.frac,
                                  reservoir=args.reservoir)
                print(f"{name}/{log}: {idx.name} in {time.time() - t:.0f} s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
