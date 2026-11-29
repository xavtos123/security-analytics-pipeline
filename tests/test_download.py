"""Checksummed download without contacting Zenodo."""

from __future__ import annotations

import hashlib
import subprocess

import pytest

from groundline.download import download_dataset


def _manifest(digest: str) -> list[dict[str, object]]:
    return [{"name": "tiny.csv", "md5": digest, "bytes": 10}]


def _curl(path, body: bytes | None, *, fail: bool = False) -> None:
    if body is None:
        script = "#!/bin/sh\nexit 1\n"
    else:
        literal = repr(body)
        script = (
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "args = sys.argv[1:]\n"
            "out = args[args.index('-o') + 1]\n"
            f"open(out, 'wb').write({literal})\n"
        )
        if fail:
            script += "raise SystemExit(1)\n"
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)


def test_download_keeps_a_file_whose_checksum_matches(tmp_path, monkeypatch):
    payload = b"groundline"
    digest = hashlib.md5(payload).hexdigest()
    monkeypatch.setattr("groundline.download.FILES", _manifest(digest))
    raw = tmp_path / "raw"
    raw.mkdir()
    dest = raw / "tiny.csv"
    dest.write_bytes(payload)
    curl = tmp_path / "curl"
    _curl(curl, None)
    assert download_dataset(raw, curl=str(curl)) == [dest]
    assert dest.read_bytes() == payload


def test_download_writes_and_verifies_a_new_file(tmp_path, monkeypatch):
    payload = b"groundline"
    digest = hashlib.md5(payload).hexdigest()
    monkeypatch.setattr("groundline.download.FILES", _manifest(digest))
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "tiny.csv").write_bytes(b"")
    (raw / "tiny.csv.partial").write_bytes(b"stale")
    curl = tmp_path / "curl"
    _curl(curl, payload)
    paths = download_dataset(raw, curl=str(curl))
    assert paths == [raw / "tiny.csv"]
    assert paths[0].read_bytes() == payload
    assert list(raw.glob("*.partial")) == []


def test_download_deletes_a_partial_when_the_checksum_does_not_match(tmp_path, monkeypatch):
    digest = hashlib.md5(b"groundline").hexdigest()
    monkeypatch.setattr("groundline.download.FILES", _manifest(digest))
    raw = tmp_path / "raw"
    curl = tmp_path / "curl"
    _curl(curl, b"not-the-file")
    with pytest.raises(RuntimeError, match="md5"):
        download_dataset(raw, curl=str(curl))
    assert not (raw / "tiny.csv").exists()
    assert list(raw.glob("*.partial")) == []


def test_download_surfaces_a_curl_failure(tmp_path, monkeypatch):
    digest = hashlib.md5(b"groundline").hexdigest()
    monkeypatch.setattr("groundline.download.FILES", _manifest(digest))
    curl = tmp_path / "curl"
    _curl(curl, b"partial", fail=True)
    with pytest.raises(subprocess.CalledProcessError):
        download_dataset(tmp_path / "raw", curl=str(curl))
