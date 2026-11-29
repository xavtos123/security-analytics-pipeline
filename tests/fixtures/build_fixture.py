"""Write the tiny headerless fixture used by the tests.

The file matches the 49-column UNSW-NB15 layout. One short line is intentionally
corrupt. One well-formed row has a label outside {0, 1} and must be dropped.
"""

from __future__ import annotations

from pathlib import Path

from groundline.schema import RAW_COLUMNS

OUT = Path(__file__).with_name("unsw_nb15_sample.csv")
T0 = 1_421_927_414

BENIGN_IP = "10.1.0.5"
SCAN_IP = "10.9.0.9"
HORIZONTAL_IP = "10.9.0.10"
FTP_IP = "10.9.0.11"
SSH_IP = "10.9.0.12"
INFINITY_IP = "10.1.0.99"
BACKDOOR_IP = "10.1.0.77"
DASH_IP = "10.1.0.66"
BAD_LABEL_IP = "10.1.0.55"


def _base(**overrides: str) -> str:
    row = {name: "0" for name in RAW_COLUMNS}
    row.update(
        {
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
            "stime": str(T0),
            "ltime": str(T0),
            "attack_cat": "",
            "label": "0",
            "sport": "40000",
            "dsport": "80",
            "dstip": "10.1.0.8",
        }
    )
    row.update(overrides)
    if len(row) != len(RAW_COLUMNS):
        raise RuntimeError("row does not cover the raw schema")
    return ",".join(row[name] for name in RAW_COLUMNS)


def _attack(**overrides: str) -> str:
    values = {
        "state": "INT",
        "dur": "0.001",
        "sbytes": "120",
        "dbytes": "0",
        "sttl": "254",
        "dttl": "0",
        "spkts": "2",
        "dpkts": "0",
        "sload": "500000",
        "dload": "0",
        "service": "-",
        "label": "1",
    }
    values.update(overrides)
    return _base(**values)


def build() -> str:
    lines: list[str] = []
    near = [
        ("80", "http", "tcp"),
        ("443", "http", "tcp"),
        ("53", "dns", "udp"),
        ("22", "ssh", "tcp"),
        ("22", "ssh", "tcp"),
    ]
    for index, (port, service, proto) in enumerate(near):
        lines.append(
            _base(
                srcip=BENIGN_IP,
                dstip="10.1.0.8",
                sport=str(41000 + index),
                dsport=port,
                service=service,
                proto=proto,
                stime=str(T0 + 500),
                ltime=str(T0 + 500),
            )
        )
    lines.append(
        _base(
            srcip=INFINITY_IP,
            sport="42001",
            dsport="80",
            dur="Infinity",
            stime=str(T0 + 600),
            ltime=str(T0 + 600),
        )
    )
    lines.append(
        _attack(
            srcip=BACKDOOR_IP,
            sport="42002",
            dsport="4444",
            attack_cat=" Backdoors ",
            stime=str(T0 + 700),
            ltime=str(T0 + 700),
        )
    )
    lines.append(
        _base(
            srcip=DASH_IP,
            sport="42003",
            dsport="9999",
            service="-",
            stime=str(T0 + 800),
            ltime=str(T0 + 800),
        )
    )
    lines.append(
        _base(
            srcip=BAD_LABEL_IP,
            sport="42004",
            label="2",
            stime=str(T0 + 900),
            ltime=str(T0 + 900),
        )
    )
    scan_time = str(T0 + 1500)
    for port in range(2000, 2030):
        lines.append(
            _attack(
                srcip=SCAN_IP,
                dstip="10.1.0.8",
                sport=str(43000 + port),
                dsport=str(port),
                attack_cat="Reconnaissance",
                stime=scan_time,
                ltime=scan_time,
            )
        )
    horizontal_time = str(T0 + 2000)
    for index in range(20):
        lines.append(
            _attack(
                srcip=HORIZONTAL_IP,
                dstip=f"10.2.0.{index + 1}",
                sport=str(44000 + index),
                dsport="80",
                service="http",
                attack_cat="Reconnaissance",
                stime=horizontal_time,
                ltime=horizontal_time,
            )
        )
    ftp_time = str(T0 + 2500)
    for index in range(12):
        lines.append(
            _attack(
                srcip=FTP_IP,
                dstip="10.1.0.20",
                sport=str(45000 + index),
                dsport="21",
                service="ftp",
                is_ftp_login="1",
                attack_cat="Fuzzers",
                stime=ftp_time,
                ltime=ftp_time,
            )
        )
    ssh_time = str(T0 + 3000)
    for index in range(12):
        lines.append(
            _attack(
                srcip=SSH_IP,
                dstip="10.1.0.20",
                sport=str(46000 + index),
                dsport="22",
                service="ssh",
                attack_cat="Exploits",
                stime=ssh_time,
                ltime=ssh_time,
            )
        )
    for index in range(40):
        benign_time = str(T0 + index * 100)
        lines.append(
            _base(
                srcip=f"10.6.0.{index + 1}",
                dstip="10.6.1.1",
                sport=str(47000 + index),
                dsport="80" if index % 2 == 0 else "443",
                service="http",
                stime=benign_time,
                ltime=benign_time,
            )
        )
        attack_time = str(T0 + index * 100 + 1)
        lines.append(
            _attack(
                srcip=f"10.7.0.{index + 1}",
                dstip="10.7.1.1",
                sport=str(48000 + index),
                dsport="80",
                service="http",
                attack_cat="Generic",
                stime=attack_time,
                ltime=attack_time,
            )
        )
    for line in lines:
        if line.count(",") != len(RAW_COLUMNS) - 1:
            raise RuntimeError(f"field count drift: {line}")
    # A short record and an over-wide record exercise permissive CSV handling.
    lines.append("this,is,bad")
    lines.append(",".join(["overflow"] * (len(RAW_COLUMNS) + 2)))
    return "\n".join(lines) + "\n"


def main() -> None:
    OUT.write_text(build(), encoding="utf-8")
    print(f"wrote {OUT} ({sum(1 for _ in OUT.open())} lines)")


if __name__ == "__main__":
    main()
