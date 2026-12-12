"""Fixtures for the page check (release 0.7.11): python tests/pagecheck/make_fixtures.py

Writes, next to this file:
  invoice.pdf            a one-page document ("Amount due: $100")
  invoice_stamped.pdf    invoice.pdf stamped by sign_pdf.py (the seal on the page), with a throwaway key pair
  invoice_edited.pdf     invoice_stamped.pdf with "$900" drawn over the amount on the page; the seal, the seal data and
                         the attached file are untouched, so the signature still matches the attached file
invoice_cover.pdf and invoice_cover_edited.pdf (the stamping page's layout) are made by the stamping page itself, in a
browser; see README.md. The throwaway private key is not kept.
"""
import io, os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "python"))
import dhsign, sign_pdf                     # noqa: E402
from PIL import Image, ImageDraw            # noqa: E402
from pypdf import PdfReader, PdfWriter      # noqa: E402
from reportlab.pdfgen import canvas         # noqa: E402
from reportlab.lib.pagesizes import letter  # noqa: E402


def artwork(path):                          # brush-like strokes on a clear background
    im = Image.new("RGBA", (400, 400), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    d.line([(90, 120), (310, 110)], fill=(30, 28, 26, 255), width=26)
    d.line([(200, 60), (195, 340)], fill=(30, 28, 26, 255), width=30)
    d.line([(110, 230), (290, 330)], fill=(30, 28, 26, 255), width=22)
    d.ellipse([(250, 200), (300, 250)], outline=(30, 28, 26, 255), width=14)
    im.save(path)


def overlay(src, dst, draw):
    w = PdfWriter(clone_from=src); pg = w.pages[0]; mb = pg.mediabox
    b = io.BytesIO(); c = canvas.Canvas(b, pagesize=(float(mb.width), float(mb.height))); draw(c); c.save()
    pg.merge_page(PdfReader(io.BytesIO(b.getvalue())).pages[0]); w.write(dst)


def main():
    doc = os.path.join(HERE, "invoice.pdf")
    c = canvas.Canvas(doc, pagesize=letter); c.setFont("Helvetica", 20)
    c.drawString(72, 700, "Invoice. Amount due: $100"); c.save()
    tmp = tempfile.mkdtemp()
    try:
        art = os.path.join(tmp, "art.png"); artwork(art)
        sk, pk = dhsign.new_key()
        reg = dhsign.register_center(sk, pk, open(art, "rb").read())
        st = sign_pdf.seal_pdf(doc, tmp, None, dhsign.lock_key(sk, pk, "throwaway"), "throwaway", art, reg)
        shutil.copy(st["sealed_path"], os.path.join(HERE, "invoice_stamped.pdf"))
    finally:
        shutil.rmtree(tmp)
    def ninehundred(c):
        c.setFillColorRGB(1, 1, 1); c.rect(60, 690, 400, 30, fill=1, stroke=0)
        c.setFillColorRGB(0, 0, 0); c.setFont("Helvetica", 20); c.drawString(72, 700, "Invoice. Amount due: $900")
    overlay(os.path.join(HERE, "invoice_stamped.pdf"), os.path.join(HERE, "invoice_edited.pdf"), ninehundred)


if __name__ == "__main__":
    main()
