"""Tests for scripts/fetch_public_evtx.py. No network: downloads are replaced by local archives."""

import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from scripts import fetch_public_evtx as f


def _zip(path: Path, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)


def _fetcher_from(archive: Path):
    calls = []

    def fetch(url, dest, max_bytes):
        calls.append(url)
        dest.write_bytes(archive.read_bytes())
    fetch.calls = calls
    return fetch


def test_sources_file_is_complete():
    srcs = f.load_sources()
    assert set(srcs) == {"evtx-attack-samples", "security-datasets", "evtx-baseline",
                         "evtx-baseline-win10"}
    for s in srcs.values():
        assert {"kind", "repo", "license", "include", "content", "benign"} <= set(s)
    assert len(srcs["evtx-attack-samples"]["ref"]) == 40


def test_url_allow_list():
    f.check_url("https://codeload.github.com/a/b/zip/abc")
    for bad in ("http://codeload.github.com/x", "https://example.com/x.zip", "file:///etc/passwd"):
        with pytest.raises(f.FetchError):
            f.check_url(bad)


def test_release_source_requires_tag_and_asset():
    src = {k: v for k, v in f.load_sources()["evtx-baseline"].items()
           if k not in ("release_tag", "asset")}
    with pytest.raises(f.FetchError, match="--release-tag"):
        f.archive_url(src, None, None)
    assert f.archive_url(src, "v1", "a.tgz").endswith("/releases/download/v1/a.tgz")


def test_evtx_baseline_is_pinned():
    src = f.load_sources()["evtx-baseline"]
    assert len(src["ref"]) == 40 and len(src["archive_sha256"]) == 64
    assert src["license"].startswith("Apache-2.0")
    assert f.archive_url(src, None, None).endswith(
        f"/releases/download/{src['release_tag']}/{src['asset']}")


def _baseline_tgz(path: Path) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for name in ("win7-x86/Security.evtx", "win7-x86/Microsoft-Windows-Sysmon%4Operational.evtx",
                     "win7-x86/System.evtx"):
            ti = tarfile.TarInfo(name)
            ti.size = 4
            tf.addfile(ti, io.BytesIO(b"EVTX"))


def test_pinned_archive_sha256_enforced(tmp_path):
    arc = tmp_path / "b.tgz"
    _baseline_tgz(arc)
    src = dict(f.load_sources()["evtx-baseline"])
    with pytest.raises(f.FetchError, match="pinned"):
        f.fetch_source("evtx-baseline", src, data_dir=tmp_path / "d", lock_path=tmp_path / "l.json",
                       fetcher=_fetcher_from(arc), update_lock=True)
    src["archive_sha256"] = f.sha256_file(arc)
    entry = f.fetch_source("evtx-baseline", src, data_dir=tmp_path / "d",
                           lock_path=tmp_path / "l.json", fetcher=_fetcher_from(arc))
    assert sorted(entry["files"]) == ["Microsoft-Windows-Sysmon%4Operational.evtx", "Security.evtx"]
    assert entry["release_tag"] == src["release_tag"] and entry["asset"] == src["asset"]


def test_safe_extract_zip_slip_and_filter(tmp_path):
    arc = tmp_path / "a.zip"
    _zip(arc, {"repo-abc/Credential Access/lsass.evtx": b"EVTX1",
               "repo-abc/../../evil.evtx": b"x",
               "repo-abc/run.ps1": b"Write-Host hi",
               "/abs/root.evtx": b"x"})
    out = f.safe_extract(arc, tmp_path / "out", ["*.evtx"])
    assert [p.name for p in out] == ["lsass.evtx"]
    assert not (tmp_path / "evil.evtx").exists()
    assert not list((tmp_path / "out").rglob("*.ps1"))


def test_safe_extract_tar_skips_links(tmp_path):
    arc = tmp_path / "a.tgz"
    with tarfile.open(arc, "w:gz") as tf:
        data = b"EVTX"
        ti = tarfile.TarInfo("baseline/win10/Security.evtx")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
        link = tarfile.TarInfo("baseline/win10/link.evtx")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tf.addfile(link)
    out = f.safe_extract(arc, tmp_path / "out", ["*.evtx"])
    assert [p.name for p in out] == ["Security.evtx"]


def test_fetch_writes_lock_and_detects_change(tmp_path):
    src = f.load_sources()["evtx-attack-samples"]
    arc1, arc2 = tmp_path / "1.zip", tmp_path / "2.zip"
    _zip(arc1, {"r/x/a.evtx": b"one"})
    _zip(arc2, {"r/x/a.evtx": b"two"})
    kw = {"data_dir": tmp_path / "data", "lock_path": tmp_path / "lock.json"}
    entry = f.fetch_source("evtx-attack-samples", src, fetcher=_fetcher_from(arc1), **kw)
    assert list(entry["files"]) == ["x/a.evtx"] and entry["ref"] == src["ref"]
    lock = json.loads((tmp_path / "lock.json").read_text())
    assert lock["evtx-attack-samples"]["archive_sha256"] == f.sha256_file(arc1)
    with pytest.raises(f.FetchError, match="--update-lock"):
        f.fetch_source("evtx-attack-samples", src, fetcher=_fetcher_from(arc2), **kw)
    f.fetch_source("evtx-attack-samples", src, fetcher=_fetcher_from(arc2), update_lock=True, **kw)


def test_verify_detects_tampering(tmp_path):
    src = f.load_sources()["evtx-attack-samples"]
    arc = tmp_path / "1.zip"
    _zip(arc, {"r/a.evtx": b"one"})
    kw = {"data_dir": tmp_path / "data", "lock_path": tmp_path / "lock.json"}
    f.fetch_source("evtx-attack-samples", src, fetcher=_fetcher_from(arc), **kw)
    assert f.verify(kw["lock_path"], kw["data_dir"]) == []
    (tmp_path / "data" / "evtx-attack-samples" / "a.evtx").write_bytes(b"tampered")
    assert f.verify(kw["lock_path"], kw["data_dir"]) == ["evtx-attack-samples/a.evtx: sha256 mismatch"]


def test_report_states_benign_availability():
    text = f.report(f.load_sources(), {})
    assert "benign data: No." in text and "not fetched" in text
