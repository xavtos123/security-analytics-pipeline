"""UNSW-NB15 acquisition manifest.

The four CSV files are the headerless full records (about 2.54 million flows)
published by UNSW Canberra. This project downloads the CC BY 4.0 redistribution
on Zenodo record 10140548 and does not vendor the files.

Original dataset:
  Moustafa, N., and Slay, J. (2015). UNSW-NB15: a comprehensive data set for
  network intrusion detection systems. Military Communications and Information
  Systems Conference (MilCIS).
  https://research.unsw.edu.au/projects/unsw-nb15-dataset

Copy fetched by the download command:
  Fu. (2023). UNSW-NB15 [Data set]. Zenodo. https://doi.org/10.5281/zenodo.10140548
  License: Creative Commons Attribution 4.0 International (CC BY 4.0).
"""

from __future__ import annotations

ZENODO_RECORD = "10140548"
ZENODO_DOI = "10.5281/zenodo.10140548"
ZENODO_LICENSE = "CC BY 4.0"
DATASET_NAME = "UNSW-NB15"

FILES: list[dict[str, object]] = [
    {
        "name": "UNSW-NB15_1.csv",
        "md5": "560dcc5981b3f6ab98027a16b053c9c1",
        "bytes": 168_979_718,
    },
    {
        "name": "UNSW-NB15_2.csv",
        "md5": "59215357fbed7c76efc6a404a8607688",
        "bytes": 165_221_021,
    },
    {
        "name": "UNSW-NB15_3.csv",
        "md5": "75e8567341edb760a23f803b920b69d4",
        "bytes": 154_588_103,
    },
    {
        "name": "UNSW-NB15_4.csv",
        "md5": "f55875cab7f037fdad40b5b737e7db5e",
        "bytes": 97_588_754,
    },
]


def file_url(name: str) -> str:
    return f"https://zenodo.org/records/{ZENODO_RECORD}/files/{name}?download=1"
