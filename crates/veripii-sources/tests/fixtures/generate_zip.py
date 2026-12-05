"""Makes the ZIP fixtures with hidden data for `tests/zip_hidden.rs`.

Run with Python 3:
    python generate_zip.py
Each file is written gzipped and base64-encoded, so the self-scan does not
read the synthetic cards inside. `card(n)` must match the tests.
"""

import base64
import gzip
import io
import os
import warnings
import zipfile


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


def people(n):
    return f"name,card\nAnn,{card(n)}\n"


CLEAN = "name,card\nAnn,none\n"


def save(name, data):
    text = base64.encodebytes(gzip.compress(data, 9, mtime=0)).decode()
    with open(f"{name}.gz.b64", "w") as out:
        out.write(text)


def fixed(name):
    """Entries with a fixed date, so the files do not change between runs."""
    info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    return info


def archive(entries, comment=b"", entry_comment=b""):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.comment = comment
        for name, text in entries:
            info = fixed(name)
            info.comment = entry_comment
            z.writestr(info, text)
    return buffer.getvalue()


class Unseekable(io.RawIOBase):
    """A stream without seek: `zipfile` then writes data descriptors."""

    def __init__(self):
        self.data = bytearray()

    def writable(self):
        return True

    def write(self, b):
        self.data += b
        return len(b)


def dup():
    """`people.csv` added again in append mode: the old copy holds card 1."""
    buffer = io.BytesIO(archive([("people.csv", people(1)), ("readme.txt", "hi\n")]))
    warnings.simplefilter("ignore")
    with zipfile.ZipFile(buffer, "a") as z:
        z.writestr(fixed("people.csv"), CLEAN)
    return buffer.getvalue()


def orphan():
    """The directory no longer lists `people.csv` (card 2), its bytes stay."""
    buffer = io.BytesIO(archive([("people.csv", people(2)), ("readme.txt", "hi\n")]))
    with zipfile.ZipFile(buffer, "a") as z:
        z.filelist = [i for i in z.filelist if i.filename != "people.csv"]
        del z.NameToInfo["people.csv"]
        z._didModify = True
    return buffer.getvalue()


def descriptor():
    """Written to a stream: every entry has a data descriptor. Nothing hidden."""
    out = Unseekable()
    with zipfile.ZipFile(out, "w") as z:
        for name, text in [("a.txt", "first\n" * 50), ("b.txt", "second\n")]:
            with z.open(fixed(name), "w") as f:
                f.write(text.encode())
    return bytes(out.data)


if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    plain = archive([("readme.txt", "hi\n")])
    save("clean.zip", archive([("people.csv", CLEAN), ("readme.txt", "hi\n")]))
    save("dup.zip", dup())
    save("orphan.zip", orphan())
    save("tail.zip", plain + people(3).encode())
    save("appended.zip", plain + archive([("more.csv", people(4))]))
    save(
        "comment.zip",
        archive(
            [("readme.txt", "hi\n")],
            comment=f"card {card(5)}".encode(),
            entry_comment=f"card {card(6)}".encode(),
        ),
    )
    save("descriptor.zip", descriptor())
