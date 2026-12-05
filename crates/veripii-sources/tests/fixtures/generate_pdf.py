"""Makes the PDF fixtures for `tests/pdf.rs`.

Run with reportlab, pypdf and cryptography installed:
    python generate_pdf.py
Each file is written gzipped and base64-encoded, so the self-scan does not
read the synthetic card inside.
"""

import base64
import gzip
import io
import os

from pypdf import PdfReader, PdfWriter
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas

# A synthetic test card (passes Luhn), split so this script is not reported.
PAN = "45320151" + "12830366"


def save(name, data):
    packed = gzip.compress(data, mtime=0)
    with open(f"{name}.pdf.gz.b64", "w") as out:
        out.write(base64.encodebytes(packed).decode())


def people():
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4, pageCompression=1, invariant=1)
    c.setAuthor("Jane Roe")
    c.setTitle("Customer export")
    c.drawString(72, 800, "Page one: nothing here")
    c.showPage()
    # Words placed apart without a space character between them.
    c.drawString(72, 800, "Customer:")
    c.drawString(140, 800, "John")
    c.drawString(170, 800, "Smith")
    c.drawString(72, 780, "Card:")
    c.drawString(110, 780, PAN)
    # Accented letters from an embedded TrueType font.
    folder = os.path.join(os.path.dirname(pdfmetrics.__file__), "..", "fonts")
    pdfmetrics.registerFont(TTFont("Vera", os.path.join(folder, "Vera.ttf")))
    c.setFont("Vera", 12)
    c.drawString(72, 760, "Straße Müller")
    c.showPage()
    # Text inside a form XObject, and invisible text as OCR layers have.
    c.beginForm("stamp")
    c.setFont("Helvetica", 12)
    c.drawString(72, 700, "Stamp " + PAN)
    c.endForm()
    c.doForm("stamp")
    t = c.beginText(72, 600)
    t.setTextRenderMode(3)
    t.textLine("Scanned " + PAN)
    c.drawText(t)
    c.showPage()
    # A form field holding a card number.
    c.drawString(72, 800, "Payment form")
    c.acroForm.textfield(name="card", value=PAN, x=72, y=700, width=200, height=20)
    c.showPage()
    c.save()
    return buf.getvalue()


def encrypt(data, user, owner, algorithm):
    w = PdfWriter()
    w.append(PdfReader(io.BytesIO(data)))
    w.encrypt(user, owner_password=owner, algorithm=algorithm)
    out = io.BytesIO()
    w.write(out)
    return out.getvalue()


def scan():
    buf = io.BytesIO()
    c = canvas.Canvas(buf, invariant=1)
    c.rect(72, 600, 300, 200, fill=1)
    c.showPage()
    c.save()
    return buf.getvalue()


plain = people()
save("people", plain)
save("password", encrypt(plain, "secret", "secret", "AES-256"))
save("owner_only", encrypt(plain, "", "owner", "RC4-128"))
save("scan", scan())
