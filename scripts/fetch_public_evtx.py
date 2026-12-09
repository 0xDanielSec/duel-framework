"""
Fetch public EVTX datasets for the DUEL x ARTEX lab into data/ (gitignored).

Safety rules:
  * HTTPS only, from an allow-list of GitHub hosts; size-capped downloads.
  * Downloaded files are untrusted: archives are extracted member by member,
    only regular files matching the source's include globs, never links or
    paths outside the destination. Nothing downloaded is ever executed.
  * Upstream publishes no checksums. The first fetch records sha256 of the
    archive and every extracted file in data/public_evtx.lock.json; later
    fetches must match it (use --update-lock to accept a deliberate change).
  * A source may pin `archive_sha256` in public_evtx_sources.json; a download
    that does not match it is always refused (--update-lock does not apply).

PowerShell examples:
    python scripts\\fetch_public_evtx.py --list
    python scripts\\fetch_public_evtx.py --source evtx-attack-samples
    python scripts\\fetch_public_evtx.py --source evtx-baseline
    python scripts\\fetch_public_evtx.py --verify
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import io
import json
import shutil
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import Callable
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
SOURCES_FILE = Path(__file__).with_name("public_evtx_sources.json")
DATA_DIR = ROOT / "data" / "public_evtx"
LOCK_FILE = ROOT / "data" / "public_evtx.lock.json"
ALLOWED_HOSTS = {"codeload.github.com", "github.com", "api.github.com",
                 "objects.githubusercontent.com", "release-assets.githubusercontent.com"}
USER_AGENT = "duel-artex-fetcher"
DEFAULT_MAX_BYTES = 4 * 1024 ** 3

Fetcher = Callable[[str, Path, int], None]


class FetchError(RuntimeError):
    pass


def load_sources(path: Path = SOURCES_FILE) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))["sources"]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_url(url: str) -> None:
    u = urlparse(url)
    if u.scheme != "https" or u.hostname not in ALLOWED_HOSTS:
        raise FetchError(f"refusing URL outside the HTTPS GitHub allow-list: {url}")


def archive_url(src: dict, release_tag: str | None, asset: str | None) -> str:
    if src["kind"] == "github_archive":
        return f"https://codeload.github.com/{src['repo']}/zip/{src['ref']}"
    if src["kind"] == "github_release":
        release_tag = release_tag or src.get("release_tag")
        asset = asset or src.get("asset")
        if not (release_tag and asset):
            raise FetchError("this source needs --release-tag and --asset (see the repo's Releases page)")
        return f"https://github.com/{src['repo']}/releases/download/{release_tag}/{asset}"
    raise FetchError(f"unknown source kind {src['kind']!r}")


def http_fetch(url: str, dest: Path, max_bytes: int) -> None:  # pragma: no cover - network
    import requests
    check_url(url)
    with requests.get(url, stream=True, timeout=60, headers={"User-Agent": USER_AGENT},
                      allow_redirects=True) as r:
        for hop in [*r.history, r]:
            check_url(hop.url)
        r.raise_for_status()
        n = 0
        with open(dest, "wb") as out:
            for chunk in r.iter_content(1 << 20):
                n += len(chunk)
                if n > max_bytes:
                    raise FetchError(f"download exceeds {max_bytes} bytes")
                out.write(chunk)


def _safe_rel(name: str) -> PurePosixPath | None:
    p = PurePosixPath(name.replace("\\", "/"))
    if p.is_absolute() or ".." in p.parts or not p.parts or ":" in p.parts[0]:
        return None
    # GitHub archives wrap everything in "<repo>-<ref>/"; drop that top folder.
    return PurePosixPath(*p.parts[1:]) if len(p.parts) > 1 else p


def _wanted(rel: PurePosixPath, include: list[str]) -> bool:
    s = rel.as_posix()
    return any(fnmatch.fnmatch(s, g) or fnmatch.fnmatch(rel.name, g) for g in include)


def safe_extract(archive: Path, dest: Path, include: list[str],
                 max_total: int = DEFAULT_MAX_BYTES) -> list[Path]:
    """Extract only regular files matching `include`; skip links and unsafe paths."""
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    written: list[Path] = []
    total = 0

    def _target(name: str) -> Path | None:
        rel = _safe_rel(name)
        if rel is None or not _wanted(rel, include):
            return None
        t = (root / rel).resolve()
        if root not in t.parents:
            return None
        return t

    def _copy(stream, target: Path, size: int) -> None:
        nonlocal total
        total += size
        if total > max_total:
            raise FetchError(f"extracted size exceeds {max_total} bytes")
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "wb") as out:
            shutil.copyfileobj(stream, out)
        written.append(target)

    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                if info.is_dir() or (info.external_attr >> 16) & 0o170000 == 0o120000:
                    continue
                t = _target(info.filename)
                if t is not None:
                    with z.open(info) as fh:
                        _copy(fh, t, info.file_size)
    elif tarfile.is_tarfile(archive):
        with tarfile.open(archive) as tf:
            for m in tf.getmembers():
                if not m.isreg():
                    continue
                t = _target(m.name)
                if t is not None:
                    fh = tf.extractfile(m)
                    if fh is not None:
                        _copy(fh, t, m.size)
    else:
        raise FetchError(f"{archive.name} is neither a zip nor a tar archive")
    return written


def load_lock(path: Path = LOCK_FILE) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def save_lock(lock: dict, path: Path = LOCK_FILE) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(lock, indent=2, sort_keys=True), encoding="utf-8")


def fetch_source(name: str, src: dict, *, data_dir: Path = DATA_DIR, lock_path: Path = LOCK_FILE,
                 fetcher: Fetcher = http_fetch, release_tag: str | None = None,
                 asset: str | None = None, update_lock: bool = False,
                 max_bytes: int = DEFAULT_MAX_BYTES) -> dict:
    url = archive_url(src, release_tag, asset)
    check_url(url)
    lock = load_lock(lock_path)
    dest = data_dir / name
    with tempfile.TemporaryDirectory(prefix="duel_fetch_") as tmp:
        arc = Path(tmp) / "archive.bin"
        fetcher(url, arc, max_bytes)
        arc_sha = sha256_file(arc)
        pinned = src.get("archive_sha256")
        default_asset = (release_tag or src.get("release_tag"), asset or src.get("asset")) == (
            src.get("release_tag"), src.get("asset"))
        if pinned and default_asset and arc_sha != pinned:
            raise FetchError(f"{name}: archive sha256 {arc_sha} != pinned {pinned} "
                             "in public_evtx_sources.json")
        prev = lock.get(name)
        if prev and prev.get("url") == url and prev["archive_sha256"] != arc_sha and not update_lock:
            raise FetchError(f"{name}: archive sha256 {arc_sha} != locked {prev['archive_sha256']} "
                             "(upstream changed or download corrupted; use --update-lock to accept)")
        if dest.exists():
            shutil.rmtree(dest)
        files = safe_extract(arc, dest, src["include"])
    entry = {
        "url": url, "ref": src.get("ref") or release_tag,
        "release_tag": release_tag or src.get("release_tag"), "asset": asset or src.get("asset"),
        "license": src.get("license"), "archive_sha256": arc_sha,
        "files": {f.relative_to(dest).as_posix(): sha256_file(f) for f in sorted(files)},
    }
    lock[name] = entry
    save_lock(lock, lock_path)
    return entry


def verify(lock_path: Path = LOCK_FILE, data_dir: Path = DATA_DIR) -> list[str]:
    problems = []
    for name, entry in load_lock(lock_path).items():
        for rel, sha in entry["files"].items():
            p = data_dir / name / rel
            if not p.exists():
                problems.append(f"{name}/{rel}: missing")
            elif sha256_file(p) != sha:
                problems.append(f"{name}/{rel}: sha256 mismatch")
    return problems


def report(sources: dict, lock: dict) -> str:
    lines = []
    for name, src in sources.items():
        entry = lock.get(name)
        got = f"{len(entry['files'])} file(s) fetched" if entry else "not fetched"
        lines += [f"{name} ({src['repo']}, license: {src['license']}) - {got}",
                  f"  content: {src['content']}", f"  benign data: {src['benign']}"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Fetch public EVTX datasets (untrusted data, never executed).")
    p.add_argument("--list", action="store_true", help="show sources and what benign data they hold")
    p.add_argument("--source")
    p.add_argument("--release-tag")
    p.add_argument("--asset")
    p.add_argument("--update-lock", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    args = p.parse_args(argv)
    sources = load_sources()
    if args.list or not (args.source or args.verify):
        print(report(sources, load_lock()))
        return 0
    if args.verify:
        problems = verify()
        print("\n".join(problems) if problems else "All locked files verified.")
        return 1 if problems else 0
    if args.source not in sources:
        print(f"unknown source {args.source!r}; known: {', '.join(sources)}", file=sys.stderr)
        return 2
    entry = fetch_source(args.source, sources[args.source], release_tag=args.release_tag,
                         asset=args.asset, update_lock=args.update_lock, max_bytes=args.max_bytes)
    print(f"{args.source}: {len(entry['files'])} file(s), archive sha256 {entry['archive_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
