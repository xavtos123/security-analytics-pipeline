"""Download the UNSW-NB15 CSV files and verify their Zenodo checksums."""

from __future__ import annotations

import hashlib
import logging
import subprocess
from pathlib import Path

from groundline.dataset import FILES, file_url

logger = logging.getLogger("groundline")


def md5_file(path: Path, chunk: int = 1 << 20) -> str:
    digest = hashlib.md5()
    with path.open("rb") as handle:
        while True:
            block = handle.read(chunk)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def needs_download(path: Path, expected_md5: str) -> bool:
    if not path.exists() or path.stat().st_size == 0:
        return True
    return md5_file(path) != expected_md5


def download_dataset(raw_dir: Path, curl: str = "curl") -> list[Path]:
    """Fetch each manifest file into ``raw_dir``. Existing matching checksums are kept."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    for spec in FILES:
        name = str(spec["name"])
        expected = str(spec["md5"])
        dest = raw_dir / name
        url = file_url(name)
        if not needs_download(dest, expected):
            logger.info("checksum ok, skipping %s", name)
            paths.append(dest)
            continue
        logger.info("downloading %s", url)
        tmp = dest.with_suffix(dest.suffix + ".partial")
        if tmp.exists():
            tmp.unlink()
        subprocess.run(
            [curl, "-fL", "--retry", "3", "--retry-delay", "2", "-o", str(tmp), url],
            check=True,
        )
        actual = md5_file(tmp)
        if actual != expected:
            tmp.unlink(missing_ok=True)
            raise RuntimeError(f"{name} md5 {actual} did not match expected {expected}")
        tmp.replace(dest)
        logger.info("verified %s (%s bytes)", name, dest.stat().st_size)
        paths.append(dest)
    return paths
