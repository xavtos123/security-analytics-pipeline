from pathlib import Path

from groundline.dataset import FILES, file_url
from groundline.download import md5_file, needs_download
from groundline.schema import LEAKAGE_COLUMNS, MODEL_FEATURES, RAW_COLUMNS


def test_manifest_is_pinned():
    assert len(FILES) == 4
    names = [spec["name"] for spec in FILES]
    assert names == [
        "UNSW-NB15_1.csv",
        "UNSW-NB15_2.csv",
        "UNSW-NB15_3.csv",
        "UNSW-NB15_4.csv",
    ]
    for spec in FILES:
        assert len(str(spec["md5"])) == 32
        assert int(spec["bytes"]) > 1_000_000
        assert file_url(str(spec["name"])) == (
            "https://zenodo.org/records/10140548/files/"
            f"{spec['name']}?download=1"
        )


def test_md5_skip(tmp_path: Path):
    path = tmp_path / "blob.txt"
    path.write_bytes(b"groundline")
    digest = md5_file(path)
    assert not needs_download(path, digest)
    assert needs_download(path, "0" * 32)
    assert needs_download(tmp_path / "missing.csv", digest)
    empty = tmp_path / "empty.csv"
    empty.write_bytes(b"")
    assert needs_download(empty, digest)


def test_model_features_exclude_identifiers_and_author_counts():
    assert set(MODEL_FEATURES).isdisjoint(LEAKAGE_COLUMNS)
    assert {"sttl", "dttl", "src_ip", "src_port", "ct_srv_src"} <= LEAKAGE_COLUMNS
    assert "ct_srv_src" not in MODEL_FEATURES
    assert "sttl" not in MODEL_FEATURES
    assert "dttl" not in MODEL_FEATURES
    assert "src_ip" not in MODEL_FEATURES
    assert "attack_category" not in MODEL_FEATURES
    assert len(RAW_COLUMNS) == 49
