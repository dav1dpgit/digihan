"""Fixtures for registered seals and notarized documents (release 0.8.0): python tests/notary/make_fixtures.py

Two throwaway key pairs, a "test person" and a "test notary"; the private keys are not kept. Writes, next to this file:
  declaration.json      the person's declaration (digihan-declaration-v1), canonical JSON, with the notary's challenge
  registered.json       the facts the tests check: the notary's ring, the person's seal over doc.txt, both public keys,
                        the person's registration record, the artwork's hash
  registered.png        the registered seal (the seal inside the notary's ring), on white, about 20 pixels per mm
  doc.txt               the document the registered seal signs
  doc.pdf               a one-page document for the notarized example
  record.pdf            doc.pdf stamped by the person with sign_pdf.py (the seal on the page)
  certificate.pdf       the notary's certificate (digihan-certificate-v1 attached), carrying record.pdf
  notarized.pdf         certificate.pdf stamped by the notary with sign_pdf.py
  registered_record.pdf record.pdf with the notary's ring in its document information (DigiHanRegistrationRing) and
                        the declaration attached (the drawn seal has no ring)
  cert_registered.pdf   a certificate whose record is registered_record.pdf (the person's seal registered); and
                        cert_registered_bad.pdf, the same with the declaration in the record edited (must fail)
  cert_*.pdf            certificates that must fail: another signer named, another time, the record missing, a second
                        file under the document's name inside the record (not stamped by the notary: the tests feed them
                        to check_notarized directly, which checks the inside)
"""
import hashlib, io, json, math, os, shutil, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "python"))
sys.path.insert(0, os.path.join(HERE, "..", "pagecheck"))
import numpy as np                          # noqa: E402
from PIL import Image, ImageDraw            # noqa: E402
from pypdf import PdfReader, PdfWriter      # noqa: E402
from pypdf.generic import NameObject, TextStringObject   # noqa: E402
from reportlab.pdfgen import canvas         # noqa: E402
from reportlab.lib.pagesizes import letter  # noqa: E402
import bip340, dhsign, sign_pdf, notary     # noqa: E402
import digihan as dh                        # noqa: E402
from make_fixtures import artwork           # noqa: E402  (tests/pagecheck)

DPMM, NSYM = 20.0, 45
G1, G2 = dh.Geometry(45, 5, 0.6), notary.REG_GEOM
canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
out = lambda n: os.path.join(HERE, n)


def ring_layer(geom, payload, ink):
    L = dh.render(geom, dh.build_stream(payload, NSYM), DPMM * 2, "empty", cell="dot", bridge="rect")
    a = 255 - np.asarray(L, np.float32)
    rgba = np.zeros(a.shape + (4,), np.uint8); rgba[..., :3] = ink; rgba[..., 3] = a.astype(np.uint8)
    return Image.fromarray(rgba, "RGBA").resize((L.size[0] // 2, L.size[1] // 2), Image.LANCZOS)


def registered_seal(payload, ring, art_png):
    size = int(math.ceil(61 * DPMM)); cv = Image.new("RGBA", (size, size), (255, 255, 255, 255))
    put = lambda im: cv.alpha_composite(im, ((size - im.size[0]) // 2, (size - im.size[1]) // 2))
    put(ring_layer(G2, ring, (34, 34, 38))); put(ring_layer(G1, payload, (178, 56, 44)))
    r = int(round((G1.r_center - 0.1) * DPMM)); art = Image.open(io.BytesIO(art_png)).convert("RGBA").resize((2 * r, 2 * r), Image.LANCZOS)
    m = Image.new("L", (2 * r, 2 * r), 0); ImageDraw.Draw(m).ellipse([0, 0, 2 * r - 1, 2 * r - 1], fill=255)
    art.putalpha(Image.fromarray(np.minimum(np.asarray(art.getchannel("A")), np.asarray(m))))
    put(art)
    return cv.convert("RGB")


def certificate(record, facts, extra=()):
    b = io.BytesIO(); c = canvas.Canvas(b, pagesize=letter); c.setFont("Helvetica-Bold", 16)
    c.drawString(72, 720, "Certificate of acknowledgment (test)")
    c.setFont("Helvetica", 11)
    for i, line in enumerate([f"Signer: {facts['signer_name']}", f"Record: {facts['record_name']}", f"Notary: {facts['notary']['name']}",
                              "Test data: not a real notarial act."]):
        c.drawString(72, 690 - 18 * i, line)
    c.save()
    w = PdfWriter(clone_from=PdfReader(io.BytesIO(b.getvalue())))
    w.add_attachment(facts["record_name"], record)
    w.add_attachment("digihan-certificate.json", json.dumps(facts, indent=1, ensure_ascii=False).encode())
    for n, data in extra:
        w.add_attachment(n, data)
    o = io.BytesIO(); w.write(o); return o.getvalue()


def stamp(path, tmp, sk, pk, art, reg, password="throwaway"):
    st = sign_pdf.seal_pdf(path, tmp, None, dhsign.lock_key(sk, pk, password), password, art, reg)
    return open(st["sealed_path"], "rb").read()


def main():
    tmp = tempfile.mkdtemp()
    try:
        art = os.path.join(tmp, "art.png"); artwork(art); art_png = open(art, "rb").read()
        skP, pkP = dhsign.new_key(); skN, pkN = dhsign.new_key()
        regP, regN = dhsign.register_center(skP, pkP, art_png), dhsign.register_center(skN, pkN, art_png)
        nfacts = {"name": "Test notary", "public_key": pkN.hex(), "commission": "TEST-0001", "commission_expires": "2099-12-31",
                  "jurisdiction": "Test County"}
        # the registered seal: declaration, the notary's ring, the person's seal over doc.txt
        t_reg = int(time.time()) - 7200
        challenge = os.urandom(32)
        ch_sig = bip340.sign(notary.challenge_message(challenge, pkP, pkN, t_reg), skP, os.urandom(32))
        decl = canon({"format": "digihan-declaration-v1", "act": "registration", "public_key": pkP.hex(),
                      "artwork_sha256": hashlib.sha256(art_png).hexdigest(), "name": "Test person", "id": None,
                      "challenge": challenge.hex(), "challenge_sig": ch_sig.hex(), "notary": nfacts, "time": t_reg})
        ring = dhsign.seal_payload(skN, pkN, decl, t_reg)
        doc = b"DigiHan test document for a registered seal. Test data, not an agreement.\n"
        t_doc = t_reg + 3600
        pay = dhsign.seal_payload(skP, pkP, doc, t_doc, hashlib.sha256(art_png).digest())
        open(out("declaration.json"), "wb").write(decl); open(out("doc.txt"), "wb").write(doc)
        registered_seal(pay, ring, art_png).save(out("registered.png"), optimize=True)
        json.dump({"ring": ring.hex(), "payload": pay.hex(), "person_pubkey": pkP.hex(), "notary_pubkey": pkN.hex(),
                   "person_registration": regP, "notary_registration": regN, "center_sha256": hashlib.sha256(art_png).hexdigest(),
                   "t_reg": t_reg, "t_doc": t_doc}, open(out("registered.json"), "w"), indent=1)
        # the notarized document: doc.pdf -> record.pdf (the person) -> certificate.pdf -> notarized.pdf (the notary)
        c = canvas.Canvas(out("doc.pdf"), pagesize=letter); c.setFont("Helvetica", 18)
        c.drawString(72, 700, "Test agreement. Test data, not an agreement."); c.save()
        record = stamp(out("doc.pdf"), os.path.join(tmp, "p"), skP, pkP, art, regP)
        open(out("record.pdf"), "wb").write(record)
        rts = dhsign.parse_payload(bytes.fromhex(PdfReader(io.BytesIO(record)).metadata["/DigiHanPayload"]))["ts"]
        facts = {"format": "digihan-certificate-v1", "act": "acknowledgment", "in_person": True, "signer_name": "Test person",
                 "signer_public_key": pkP.hex(), "record_name": "record.pdf", "record_sha256": hashlib.sha256(record).hexdigest(),
                 "record_stamped_at": rts, "notary": nfacts, "time": int(time.time())}
        open(out("certificate.pdf"), "wb").write(certificate(record, facts))
        open(out("notarized.pdf"), "wb").write(stamp(out("certificate.pdf"), os.path.join(tmp, "n"), skN, pkN, art, regN))
        # certificates that must fail inside
        open(out("cert_other_signer.pdf"), "wb").write(certificate(record, dict(facts, signer_public_key=pkN.hex())))
        open(out("cert_other_time.pdf"), "wb").write(certificate(record, dict(facts, time=facts["time"] - 2 * 86400)))
        open(out("cert_no_record.pdf"), "wb").write(certificate(record, dict(facts, record_sha256=hashlib.sha256(b"x").hexdigest())))
        w = PdfWriter(clone_from=PdfReader(io.BytesIO(record)))
        w.add_attachment(PdfReader(io.BytesIO(record)).metadata.get("/DigiHanSealedFile") or "original.pdf", b"%PDF-1.4 not the document\n")
        o = io.BytesIO(); w.write(o); decoy = o.getvalue()
        open(out("cert_decoy.pdf"), "wb").write(certificate(decoy, dict(facts, record_sha256=hashlib.sha256(decoy).hexdigest())))
        # a stamped PDF whose file carries the notary's ring and the declaration (release 0.8.0; the stamping page draws
        # the ring from stage 2): record.pdf's seal is the person's seal over doc.pdf, so the ring is checked against it
        w = PdfWriter(clone_from=PdfReader(io.BytesIO(record)))
        w.add_metadata({"/DigiHanRegistrationRing": ring.hex()}); w.add_attachment("digihan-declaration.json", decl)
        o = io.BytesIO(); w.write(o); regrec = o.getvalue(); open(out("registered_record.pdf"), "wb").write(regrec)
        # a notarized document whose record is stamped with the registered seal; and one whose declaration was edited
        open(out("cert_registered.pdf"), "wb").write(certificate(regrec, dict(facts, record_name="registered_record.pdf",
                                                                               record_sha256=hashlib.sha256(regrec).hexdigest())))
        w = PdfWriter(clone_from=PdfReader(io.BytesIO(record)))
        w.add_metadata({"/DigiHanRegistrationRing": ring.hex()}); w.add_attachment("digihan-declaration.json", decl.replace(b"Test person", b"Test persoN"))
        o = io.BytesIO(); w.write(o); badrec = o.getvalue()
        open(out("cert_registered_bad.pdf"), "wb").write(certificate(badrec, dict(facts, record_name="registered_record.pdf",
                                                                                   record_sha256=hashlib.sha256(badrec).hexdigest())))
    finally:
        shutil.rmtree(tmp)


if __name__ == "__main__":
    main()
