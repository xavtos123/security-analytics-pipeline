"""Category cleanup, auth flags, and the columns the model is allowed to see."""

from __future__ import annotations

import pytest

from groundline.features import normalize
from groundline.ingest import read_raw
from groundline.model import _prepare, _transformer
from groundline.schema import (
    ATTACK_CATEGORY_MAP,
    AUTH_PORTS,
    AUTH_SERVICES,
    LEAKAGE_COLUMNS,
    MODEL_FEATURES,
)
from tests.frames import flow_matrix
from tests.raw_csv import raw_line, write_csv

# Ports and service names that must not count as authentication.
_NOT_AUTH_PORTS = (1, 20, 53, 80, 443, 8080)
_NOT_AUTH_SERVICES = ("http", "dns", "ftp-data", "ssl", "-", "")


def test_attack_categories_fold_case_and_blanks(spark, tmp_path):
    lines = []
    expect = {}
    for index, (key, canonical) in enumerate(ATTACK_CATEGORY_MAP.items()):
        src = f"10.4.0.{index + 1}"
        lines.append(
            raw_line(srcip=src, label="1", attack_cat=f" {key.upper()} ", sport=str(index))
        )
        expect[src] = canonical
    lines.append(raw_line(srcip="10.4.1.1", label="0", attack_cat=""))
    lines.append(raw_line(srcip="10.4.1.2", label="1", attack_cat=""))
    lines.append(raw_line(srcip="10.4.1.3", label="1", attack_cat="not a category"))
    lines.append(raw_line(srcip="10.4.1.4", label="0", attack_cat=" Generic "))
    expect["10.4.1.1"] = "Normal"
    expect["10.4.1.2"] = "Unspecified"
    expect["10.4.1.3"] = "Not A Category"
    expect["10.4.1.4"] = "Generic"

    path = write_csv(tmp_path / "cats.csv", lines)
    found = normalize(read_raw(spark, [path])).collect()
    rows = {row["src_ip"]: row["attack_category"] for row in found}
    assert rows == expect


def test_auth_flags_follow_the_port_and_service_sets(spark, tmp_path):
    lines = []
    for index, port in enumerate(sorted(AUTH_PORTS)):
        lines.append(
            raw_line(
                srcip=f"10.5.0.{index + 1}",
                dsport=str(port),
                service="http",
                sport=str(50000 + index),
            )
        )
    for index, port in enumerate(_NOT_AUTH_PORTS):
        lines.append(
            raw_line(
                srcip=f"10.5.1.{index + 1}",
                dsport=str(port),
                service="http",
                sport=str(51000 + index),
            )
        )
    for index, service in enumerate(sorted(AUTH_SERVICES)):
        lines.append(
            raw_line(
                srcip=f"10.5.2.{index + 1}",
                dsport="80",
                service=f" {service.upper()} ",
                sport=str(52000 + index),
            )
        )
    for index, service in enumerate(_NOT_AUTH_SERVICES):
        lines.append(
            raw_line(
                srcip=f"10.5.3.{index + 1}",
                dsport="80",
                service=service,
                sport=str(53000 + index),
            )
        )
    lines.append(raw_line(srcip="10.5.4.1", dsport="22", service="http", is_ftp_login="1"))
    lines.append(raw_line(srcip="10.5.4.2", dsport="80", service="http", is_ftp_login="1"))

    path = write_csv(tmp_path / "auth.csv", lines)
    rows = {row["src_ip"]: row for row in normalize(read_raw(spark, [path])).collect()}

    for index, _port in enumerate(sorted(AUTH_PORTS)):
        row = rows[f"10.5.0.{index + 1}"]
        assert int(row["is_auth_port"]) == 1
        assert int(row["is_auth_service"]) == 0
    for index, _port in enumerate(_NOT_AUTH_PORTS):
        row = rows[f"10.5.1.{index + 1}"]
        assert int(row["is_auth_port"]) == 0
        assert int(row["is_auth_service"]) == 0
    for index, service in enumerate(sorted(AUTH_SERVICES)):
        row = rows[f"10.5.2.{index + 1}"]
        assert row["service"] == service
        assert int(row["is_auth_service"]) == 1
        assert int(row["is_auth_port"]) == 0
    for index, _service in enumerate(_NOT_AUTH_SERVICES):
        row = rows[f"10.5.3.{index + 1}"]
        assert int(row["is_auth_service"]) == 0
        assert int(row["is_auth_port"]) == 0

    assert int(rows["10.5.4.1"]["is_auth_port"]) == 1
    assert int(rows["10.5.4.2"]["is_auth_port"]) == 0
    assert int(rows["10.5.4.2"]["is_auth_service"]) == 0


def test_grouping_buckets_known_values_and_collapses_the_rest(spark, tmp_path):
    path = write_csv(
        tmp_path / "groups.csv",
        [
            raw_line(srcip="10.6.0.1", proto="UDP", service="DNS", state=" fin "),
            raw_line(srcip="10.6.0.2", proto="igmp", service="-", state="XYZ"),
            raw_line(srcip="10.6.0.3", proto="", service="", state=""),
            raw_line(srcip="10.6.0.4", proto="sctp", service="ftp-data", state="CON"),
        ],
    )
    rows = {row["src_ip"]: row for row in normalize(read_raw(spark, [path])).collect()}

    known = rows["10.6.0.1"]
    assert known["protocol"] == "udp"
    assert known["service"] == "dns"
    assert known["state"] == "FIN"
    assert known["proto_group"] == "udp"
    assert known["service_group"] == "dns"
    assert known["state_group"] == "fin"

    other = rows["10.6.0.2"]
    assert other["proto_group"] == "other"
    assert other["service_group"] == "none"
    assert other["state_group"] == "other"

    blank = rows["10.6.0.3"]
    assert blank["protocol"] is None
    assert blank["service"] is None
    assert blank["state"] is None
    assert blank["proto_group"] == "other"
    assert blank["service_group"] == "none"
    assert blank["state_group"] == "other"

    listed = rows["10.6.0.4"]
    assert listed["proto_group"] == "sctp"
    assert listed["service_group"] == "ftp-data"
    assert listed["state_group"] == "con"


def test_prepare_keeps_only_model_features_and_encodes_unknown_levels():
    frame = flow_matrix([0, 1, 0, 1], start=10, separable=True)
    frame["surprise"] = [1, 2, 3, 4]
    matrix, labels = _prepare(frame)
    assert list(matrix.columns) == list(MODEL_FEATURES)
    assert set(matrix.columns).isdisjoint(LEAKAGE_COLUMNS)
    assert labels.tolist() == [0, 1, 0, 1]

    transformer = _transformer()
    fitted = transformer.fit_transform(matrix)
    assert fitted.shape == (4, len(MODEL_FEATURES))

    novel = matrix.copy()
    novel.loc[:, "proto_group"] = "not-a-protocol"
    novel.loc[0, "service_group"] = None
    transformed = transformer.transform(_prepare(novel.assign(is_attack=0))[0])
    # Categorical columns are the leading block. Unseen levels become -1.
    assert transformed[0, 0] == -1
    assert transformed[0, 1] == -1
    assert set(transformed[:, 0].tolist()) == {-1}


def test_prepare_rejects_a_frame_missing_a_feature():
    frame = flow_matrix([0, 1], start=1)
    frame = frame.drop(columns=["byte_ratio"])
    with pytest.raises(ValueError, match="byte_ratio"):
        _prepare(frame)
