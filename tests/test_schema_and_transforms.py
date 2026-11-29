from pyspark.sql import functions as F
from pyspark.sql.types import DateType, DoubleType, LongType, StringType, TimestampType

from tests.fixtures.build_fixture import (
    BACKDOOR_IP,
    BAD_LABEL_IP,
    BENIGN_IP,
    DASH_IP,
    INFINITY_IP,
)


def test_curated_schema_and_partition(curated):
    frame, stats, output = curated
    columns = set(frame.columns)
    for name in ["src_ip", "dst_ip", "dst_port", "event_ts", "event_date", "is_attack", "dur"]:
        assert name in columns
    assert isinstance(frame.schema["src_ip"].dataType, StringType)
    assert isinstance(frame.schema["dst_ip"].dataType, StringType)
    assert isinstance(frame.schema["dst_port"].dataType, LongType)
    assert isinstance(frame.schema["dur"].dataType, DoubleType)
    assert isinstance(frame.schema["event_ts"].dataType, TimestampType)
    assert isinstance(frame.schema["event_date"].dataType, DateType)
    assert any(output.glob("event_date=*"))
    assert stats["rows"] > 0
    assert stats["rows_corrupt"] >= 1
    assert stats["partitioned_by"] == "event_date"


def test_transforms_normalize_known_rows(curated):
    frame, stats, _ = curated
    infinity = frame.filter(F.col("src_ip") == INFINITY_IP).collect()
    assert len(infinity) == 1
    assert infinity[0]["dur"] is None
    assert infinity[0]["attack_category"] == "Normal"
    assert int(infinity[0]["is_attack"]) == 0

    backdoor = frame.filter(F.col("src_ip") == BACKDOOR_IP).collect()
    assert len(backdoor) == 1
    assert backdoor[0]["attack_category"] == "Backdoor"
    assert int(backdoor[0]["is_attack"]) == 1

    dashed = frame.filter(F.col("src_ip") == DASH_IP).collect()
    assert len(dashed) == 1
    assert dashed[0]["service_group"] == "none"
    assert int(dashed[0]["is_auth_port"]) == 0

    benign = frame.filter(F.col("src_ip") == BENIGN_IP).collect()
    assert benign
    assert all(row["attack_category"] == "Normal" for row in benign)
    ssh = [row for row in benign if int(row["dst_port"]) == 22]
    web = [row for row in benign if int(row["dst_port"]) == 80]
    assert ssh and all(int(row["is_auth_port"]) == 1 for row in ssh)
    assert ssh and all(int(row["is_auth_service"]) == 1 for row in ssh)
    assert web and all(int(row["is_auth_port"]) == 0 for row in web)

    ratio_row = web[0]
    expected = ratio_row["sbytes"] / (ratio_row["sbytes"] + ratio_row["dbytes"] + 1.0)
    assert abs(ratio_row["byte_ratio"] - expected) < 1e-9

    assert frame.filter(F.col("src_ip") == BAD_LABEL_IP).count() == 0
    assert stats["rows_dropped"] >= 2
