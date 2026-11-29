PYTHON ?= python3
export SPARK_LOCAL_IP ?= 127.0.0.1

.PHONY: setup download run test lint ci clean

setup:
	$(PYTHON) -m pip install -e ".[dev]"

download:
	$(PYTHON) -m groundline download

run:
	$(PYTHON) -m groundline run

test:
	$(PYTHON) -m pytest -q --cov=groundline --cov-report=term-missing

lint:
	$(PYTHON) -m ruff check src tests

ci: lint test

clean:
	rm -rf data/curated data/model_input data/spark reports
