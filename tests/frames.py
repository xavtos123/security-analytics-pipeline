"""Pandas frames shaped like the model matrix, for tests that skip Spark."""

from __future__ import annotations

import pandas as pd

from groundline.schema import MODEL_CATEGORICAL, MODEL_NUMERIC


def flow_matrix(
    labels: list[int],
    start: int,
    *,
    separable: bool = True,
) -> pd.DataFrame:
    """One row per label. ``separable`` puts the class in the model features.

    When ``separable`` is false every model feature is constant, so a column
    outside ``MODEL_FEATURES`` is the only place a label can hide.
    """
    rows = []
    for index, label in enumerate(labels):
        row = {column: 0.0 for column in MODEL_NUMERIC}
        if separable and label:
            row["dur"] = 0.01
            row["dbytes"] = 0.0
        else:
            row["dur"] = 1.0
            row["dbytes"] = 50.0
        row["dst_port"] = 80
        row["is_auth_port"] = 0
        row["is_auth_service"] = 0
        for column in MODEL_CATEGORICAL:
            row[column] = "int" if separable and label else "con"
        row["src_ip"] = f"10.0.0.{index + 1}"
        row["dst_ip"] = "10.1.0.1"
        row["src_port"] = 40000 + index
        row["stime"] = start + index
        row["is_attack"] = int(label)
        row["attack_category"] = "Generic" if label else "Normal"
        row["sttl"] = 254 if label else 31
        row["dttl"] = 0 if label else 29
        row["ct_srv_src"] = 40 if label else 1
        rows.append(row)
    return pd.DataFrame(rows)
