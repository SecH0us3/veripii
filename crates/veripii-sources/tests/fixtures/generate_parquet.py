"""Rebuilds the Parquet fixtures with pyarrow and polars:

    python3 -m venv /tmp/pq && /tmp/pq/bin/pip install pyarrow polars
    /tmp/pq/bin/python generate_parquet.py

The test card is split so that scans of this file stay quiet.
"""
import base64
import gzip
import os

import polars as pl
import pyarrow as pa
import pyarrow.parquet as pq

os.chdir(os.path.dirname(os.path.abspath(__file__)))
PAN = "45320151" + "12830366"
n = 50
people = pa.table({
    "id": list(range(1, n + 1)),
    "name": [f"user {i}" for i in range(1, n + 1)],
    "card": [PAN if i == 41 else "none" for i in range(1, n + 1)],
    "amount": [i * 1.5 for i in range(1, n + 1)],
    "tags": [[f"t{i}", "x"] for i in range(1, n + 1)],
    "address": [{"city": "Riga", "zip": f"LV-{i:04d}"} for i in range(1, n + 1)],
    "attrs": pa.array([[("k", "v")] for _ in range(n)], type=pa.map_(pa.string(), pa.string())),
    "raw": [b"\x00\x01" if i == 3 else f"blob {i}".encode() for i in range(1, n + 1)],
})
# Several row groups and version 2 data pages.
pq.write_table(people, "people.parquet", row_group_size=16, data_page_version="2.0")
# Polars writes zstd by default.
pl.DataFrame({"card": ["none", PAN]}).write_parquet("polars.parquet")
# One page of 20 MB of the same letter: it packs far beyond the allowed ratio.
pq.write_table(
    pa.table({"z": ["a" * 20_000_000]}),
    "bomb.parquet",
    compression="zstd",
    use_dictionary=False,
    data_page_size=64 << 20,
    write_statistics=False,
)
# Two row groups: the first has a text value that is not UTF-8, the second a card.
damaged = pa.table({"note": pa.array([b"ok", b"\xff bad", b"fine", PAN.encode()], type=pa.binary())})
pq.write_table(damaged.cast(pa.schema([("note", pa.string())]), safe=False), "damaged.parquet", row_group_size=2)
# 1,001 columns: read in two parts. A UUID column and the card in the last.
wide = {f"c{i}": pa.array([1, 2], type=pa.int8()) for i in range(1, 1000)}
wide["id"] = pa.array([bytes(range(16)), bytes(range(16, 32))], type=pa.uuid())
wide["card"] = ["none", PAN]
pq.write_table(pa.table(wide), "wide.parquet", write_statistics=False)
for name in ["people", "polars", "bomb", "damaged", "wide"]:
    data = open(f"{name}.parquet", "rb").read()
    text = base64.b64encode(gzip.compress(data, 9, mtime=0)).decode()
    with open(f"{name}.parquet.gz.b64", "w") as out:
        out.write("\n".join(text[i:i + 76] for i in range(0, len(text), 76)) + "\n")
    os.remove(f"{name}.parquet")
