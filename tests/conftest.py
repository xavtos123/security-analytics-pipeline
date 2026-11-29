from __future__ import annotations

from pathlib import Path

import pytest

from groundline.ingest import ingest
from groundline.spark_session import build_spark

FIXTURE = Path(__file__).parent / "fixtures" / "unsw_nb15_sample.csv"


@pytest.fixture(scope="session")
def spark():
    session = build_spark(
        app="groundline-tests",
        driver_memory="1g",
        shuffle_partitions=2,
        local_dir=Path("/tmp/groundline-test-spark"),
    )
    yield session
    session.stop()


@pytest.fixture(scope="session")
def curated(spark, tmp_path_factory):
    output = tmp_path_factory.mktemp("curated")
    frame, stats = ingest(spark, [FIXTURE], output)
    return frame, stats, output
