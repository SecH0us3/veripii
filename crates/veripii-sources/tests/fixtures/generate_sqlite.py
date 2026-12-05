"""Makes the SQLite fixtures with deleted rows for `tests/sqlite.rs`.

Run with Python 3 (its `sqlite3` module):
    python generate_sqlite.py
Each file is written gzipped and base64-encoded, so the self-scan does not
read the synthetic cards inside. `card(n)` must match the tests.
"""

import base64
import gzip
import os
import random
import shutil
import sqlite3
import tempfile


def card(n):
    """A synthetic card number that passes Luhn: 4, fourteen digits of n, check digit."""
    digits = "4" + f"{n:014d}"
    total = 0
    for i, d in enumerate(reversed(digits)):
        v = int(d)
        if i % 2 == 0:
            v *= 2
            if v > 9:
                v -= 9
        total += v
    return digits + str((10 - total % 10) % 10)


def save(name, data):
    text = base64.encodebytes(gzip.compress(data, 9, mtime=0)).decode()
    with open(f"{name}.gz.b64", "w") as out:
        out.write(text)


def people(c):
    c.execute("pragma page_size=512")
    c.execute("pragma auto_vacuum=0")
    c.execute(
        "create table people(id integer primary key, name text, email text, card text, note text)"
    )


def insert(c, ids):
    c.execute("begin")
    for i in ids:
        c.execute(
            "insert into people values (?, ?, ?, ?, 'ok')",
            (i, f"user {i}", f"user{i}@example.com", card(i)),
        )
    c.execute("commit")


def build(name, steps, files=("",)):
    work = tempfile.mkdtemp()
    path = os.path.join(work, "db")
    c = sqlite3.connect(path, isolation_level=None)
    c.execute("pragma secure_delete=0")
    steps(c, path)
    # Copied before closing: closing checkpoints and removes the -wal file.
    for suffix in files:
        with open(path + suffix, "rb") as f:
            save(name + suffix, f.read())
    c.close()
    shutil.rmtree(work)


def deleted(c, _):
    """Rows 150-159 changed to a longer row, then rows 10, 20, ..., 100
    deleted one by one and 200-239 deleted together."""
    people(c)
    insert(c, range(1, 301))
    for i in range(150, 160):
        c.execute(
            "update people set card=?, note=? where id=?",
            (card(1000 + i), "changed " * 10, i),
        )
    for i in range(10, 101, 10):
        c.execute("delete from people where id=?", (i,))
    c.execute("delete from people where id between 200 and 239")


def inserts(c, _):
    """Only inserts, in random order, with an index: pages split and move
    cells, but nothing was deleted."""
    people(c)
    c.execute("create index by_email on people(email)")
    ids = list(range(1, 501))
    random.Random(7).shuffle(ids)
    insert(c, ids)


def wal(c, _):
    """Row 999 is added and deleted after the last checkpoint: it is only in
    the -wal file. `secure_delete=2` is the macOS default."""
    c.execute("pragma secure_delete=2")
    c.execute("pragma journal_mode=wal")
    c.execute("pragma wal_autocheckpoint=0")
    people(c)
    insert(c, range(1, 51))
    c.execute("pragma wal_checkpoint(truncate)")
    insert(c, [999])
    c.execute("delete from people where id=999")


def persist(c, _):
    """Row 777's card is replaced; the old page stays in the journal, whose
    header is zeroed after the commit."""
    c.execute("pragma journal_mode=persist")
    people(c)
    insert(c, [777])
    c.execute("update people set card='none' where id=777")


if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    build("deleted.db", deleted)
    build("inserts.db", inserts)
    build("wal.db", wal, files=("", "-wal"))
    build("persist.db", persist, files=("-journal",))
