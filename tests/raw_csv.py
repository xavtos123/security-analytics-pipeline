"""Headerless UNSW-NB15 rows for tests that build their own CSVs."""

from __future__ import annotations

from pathlib import Path

from groundline.schema import RAW_COLUMNS

# 2015-01-22 11:50:14 UTC. Hour 11, and inside the 11:50 tumbling minute.
FIXTURE_STIME = "1421927414"


def raw_line(**overrides: str) -> str:
    row = {name: "0" for name in RAW_COLUMNS}
    row.update(
        {
            "srcip": "10.0.0.1",
            "sport": "40000",
            "dstip": "10.0.0.2",
            "dsport": "80",
            "proto": "tcp",
            "state": "CON",
            "dur": "1.0",
            "sbytes": "400",
            "dbytes": "800",
            "sttl": "31",
            "dttl": "29",
            "service": "http",
            "sload": "1000",
            "dload": "2000",
            "spkts": "6",
            "dpkts": "5",
            "swin": "255",
            "dwin": "255",
            "smean": "60",
            "dmean": "80",
            "sinpkt": "10",
            "dinpkt": "10",
            "tcprtt": "0.05",
            "synack": "0.02",
            "ackdat": "0.03",
            "stime": FIXTURE_STIME,
            "ltime": FIXTURE_STIME,
            "attack_cat": "",
            "label": "0",
        }
    )
    unknown = set(overrides) - set(RAW_COLUMNS)
    if unknown:
        raise AssertionError(f"not raw columns: {sorted(unknown)}")
    row.update(overrides)
    return ",".join(row[name] for name in RAW_COLUMNS)


def write_csv(path: Path, lines: list[str]) -> Path:
    text = "\n".join(lines)
    if text:
        text += "\n"
    path.write_text(text, encoding="utf-8")
    return path
