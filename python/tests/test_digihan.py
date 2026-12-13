"""DigiHan format v0.4 tests. Run from the python/ folder:  python -m pytest tests"""
import csv, hashlib, json, os, sys
import numpy as np
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import bip340, dhsign, digihan as dh  # noqa: E402

G = dh.Geometry(45, 5, 0.6)
GS = dh.Geometry(45, 5, 0.6, square=True)


def test_bip340_official_vectors():
    n = 0
    for row in csv.DictReader(open(os.path.join(HERE, "bip340_test_vectors.csv"))):
        n += 1
        pk, msg, sig = (bytes.fromhex(row[k]) for k in ("public key", "message", "signature"))
        assert bip340.verify(msg, pk, sig) == (row["verification result"] == "TRUE"), row["index"]
        if row["secret key"]:
            sk, aux = bytes.fromhex(row["secret key"]), bytes.fromhex(row["aux_rand"])
            assert bip340.pubkey_gen(sk) == pk and bip340.sign(msg, sk, aux) == sig
    assert n == 19


def test_geometry_v03():
    assert G.cells == [188, 195, 202, 210, 217]
    assert G.capacity_bits == 1012 == len(dh.SYNC_BITS) + 8 * (dh.PAYLOAD_BYTES + dh.NSYM_DEFAULT)
    assert abs((G.r_locator - G.r_center) - 1.2) < 1e-9          # guard band
    assert abs(dh.START_ANGLE + np.pi / 2) < 1e-12                 # bit 0 at 12 o'clock


@pytest.mark.parametrize("geom", [G, GS], ids=["round", "square"])
@pytest.mark.parametrize("cell", ["dot", "arc"])
def test_round_trip(geom, cell):
    p = np.random.default_rng(7).integers(0, 256, 78, dtype=np.uint8).tobytes()
    img = dh.render(geom, dh.build_stream(p, 45), 15.0, "text", cell=cell)
    got, n = dh.decode(img, geom, 45)
    assert got == p and n == 0


def test_seal_inside_a_seal_reads_the_outer_ring():
    """2026-11-24: a seal whose artwork is a picture of another seal, ring and all (SPEC section 8, step 1):
    the outer ring is the seal; the inner one is artwork. Two and three deep."""
    from PIL import Image, ImageDraw
    rng = np.random.default_rng(11)
    def seal(payload, art):
        im = dh.render(G, dh.build_stream(payload, 45), 15.0, "empty", cell="dot").convert("L")
        if art is not None:                                      # as the stamping page draws an uploaded picture
            side = int(round(2 * G.r_center * 15.0)); c = im.width / 2
            a = art.resize((side, side), Image.LANCZOS)
            m = Image.new("L", (side, side), 0); ImageDraw.Draw(m).ellipse([0, 0, side - 1, side - 1], fill=255)
            im.paste(a, (int(c - side / 2), int(c - side / 2)), m)
        return im
    p1, p2, p3 = (rng.integers(0, 256, 78, dtype=np.uint8).tobytes() for _ in range(3))
    two = seal(p2, seal(p1, None)); three = seal(p3, two)
    assert dh.decode(two, G, 45)[0] == p2
    assert dh.decode(three, G, 45)[0] == p3


def test_bit0_under_key_bridge():
    s = np.zeros(1012, np.uint8); s[0] = 1
    a = np.asarray(dh.render(G, s, 15.0, "empty", cell="dot"))
    S = a.shape[0]; c = S / 2
    yy, xx = np.mgrid[0:S, 0:S]; r = np.hypot(xx - c, yy - c) / 15.0
    ys, xs = np.nonzero((a < 128) & (r > G.r_band_in) & (r < G.r_band_out))
    ang = np.degrees(np.arctan2(ys.mean() - c, xs.mean() - c))
    assert abs(ang - (-90 + 360 * 0.43 / G.cells[0])) < 0.5


def test_sign_verify_and_tamper():
    sk, pk = dhsign.new_key()
    art = b"center-art-bytes"
    reg = dhsign.register_center(sk, pk, art)
    assert dhsign.check_registration(reg)
    doc, ts = b"an exact document", 1767225600
    ch = hashlib.sha256(art).digest()
    p = dhsign.seal_payload(sk, pk, doc, ts, ch)
    assert len(p) == 78 and p[0] >> 4 == 1 and p[0] & 0x04
    keyring = {dhsign.fingerprint(pk).hex(): pk}
    ok, _, _ = dhsign.verify_payload(p, doc, keyring, [reg])
    assert ok
    assert not dhsign.verify_payload(p, doc + b" ", keyring, [reg])[0]           # one byte changed
    q = bytearray(p); q[9:14] = (ts - 3600).to_bytes(5, "big")                   # time edited
    assert not dhsign.verify_payload(bytes(q), doc, keyring, [reg])[0]


def test_signed_message_tag():
    m = dhsign.signed_message(b"\0" * 32, 0, b"\0" * 8)
    assert m == bip340.tagged_hash("DigiHan/v1", b"\0" * 45)


# ---- v0.4: "no earlier than" block anchor ----
GENESIS = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"   # Bitcoin block 0


def test_anchor_no_earlier_than_block():
    sk, pk = dhsign.new_key()
    doc = b"anchored document"
    bh = dhsign.block_hash_bytes(GENESIS)
    p = dhsign.seal_payload(sk, pk, doc, 0, anchor=(0, bh))
    f = dhsign.parse_payload(p)
    assert f["flags"] & dhsign.FLAG_ANCHOR and f["ts"] == 0
    keyring = {dhsign.fingerprint(pk).hex(): pk}
    ok, lines, _ = dhsign.verify_payload(p, doc, keyring, [], block_hash_at=lambda h: bh if h == 0 else None)
    assert ok and any("no earlier than Bitcoin block 0" in l for l in lines)
    wrong = bytes(32)                                         # a different chain or a made-up block
    assert not dhsign.verify_payload(p, doc, keyring, [], block_hash_at=lambda h: wrong)[0]
    assert not dhsign.verify_payload(p, doc, keyring, [])[0]  # no block hash available: cannot pass


def test_anchor_with_center_and_tamper():
    sk, pk = dhsign.new_key()
    art = b"art"; reg = dhsign.register_center(sk, pk, art)
    bh = dhsign.block_hash_bytes(GENESIS)
    p = dhsign.seal_payload(sk, pk, b"doc", 0, hashlib.sha256(art).digest(), anchor=(0, bh))
    kr = {dhsign.fingerprint(pk).hex(): pk}
    assert dhsign.verify_payload(p, b"doc", kr, [reg], block_hash_at=lambda h: bh)[0]
    q = bytearray(p); q[9:14] = (1).to_bytes(5, "big")       # claim a higher block number
    assert not dhsign.verify_payload(bytes(q), b"doc", kr, [reg], block_hash_at=lambda h: bh)[0]


# ------------------------------------------------ OpenTimestamps (no later than) ---
import ots  # noqa: E402

OTSD = os.path.join(HERE, "ots")
HELLO_ROOT = "8a1b66ecb7cbd07d8139a7e7d7f2c41aab1f5009b8364aaf61d03ad245e47e00"   # block 358391


def _read(*p):
    return open(os.path.join(OTSD, *p), "rb").read()


def test_ots_reads_and_writes_standard_proofs():
    for name, btc, pend in [("hello-world.txt", [(358391, HELLO_ROOT)], []),
                            ("two-calendars.txt", [], ["https://alice.btc.calendar.opentimestamps.org",
                                                       "https://bob.btc.calendar.opentimestamps.org"]),
                            ("different-blockchains.txt", [(455605, "2a19192cf00fb1baeea516b69b3a62195849589b4caafeb6ad6ebba58b9ae69a")], None)]:
        raw = _read(name + ".ots")
        p = ots.Proof.from_bytes(raw)
        assert p.digest == hashlib.sha256(_read(name)).digest()
        assert p.bitcoin() == btc
        if pend is not None:
            assert p.pending() == pend
        assert p.to_bytes() == raw                      # byte-identical round trip
    for bad in ("bad-major-version.ots", "exceeds-max-msg-length.ots"):
        with pytest.raises(ots.ProofError):
            ots.Proof.from_bytes(_read("invalid", bad))
    with pytest.raises(ots.ProofError):
        ots.Proof.from_bytes(_read("hello-world.txt.ots")[:-3])      # cut short


def test_ots_verify_against_block():
    p, data = ots.Proof.from_bytes(_read("hello-world.txt.ots")), _read("hello-world.txt")
    assert ots.verify(p, data, lambda h: (HELLO_ROOT, 1_432_800_000) if h == 358391 else None) == (358391, 1_432_800_000)
    with pytest.raises(ots.ProofError, match="does not match"):
        ots.verify(p, data, lambda h: ("00" * 32, 0))
    with pytest.raises(ots.ProofError, match="different data"):
        ots.verify(p, data + b"x", lambda h: (HELLO_ROOT, 0))
    with pytest.raises(ots.ProofError, match="could not be fetched"):
        ots.verify(p, data, lambda h: None)


def test_ots_stamp_upgrade_verify_a_seal():
    """A seal's payload through a simulated calendar: stamp -> pending -> upgrade -> Bitcoin -> verify."""
    sk, pk = dhsign.new_key()
    payload = dhsign.seal_payload(sk, pk, b"contract", 1_790_000_000)
    d = ots.payload_digest(payload)
    t4 = (1_790_000_100).to_bytes(4, "big")
    pool, cal = "https://a.pool.opentimestamps.org", "https://alice.btc.calendar.opentimestamps.org"
    leaf = t4 + d                                          # the calendar prepends its time
    tx_prefix, tx_suffix = b"\x01" * 40, b"\x02" * 12      # stand-ins for the calendar's transaction
    inner = hashlib.sha256(hashlib.sha256(tx_prefix + hashlib.sha256(leaf).digest() + tx_suffix).digest()).digest()
    root = hashlib.sha256(hashlib.sha256(inner + b"\x03" * 32).digest()).digest()

    def http(url, data=None):
        if url == pool + "/digest":
            assert data == d
            return bytes([0xF1]) + ots._varbytes(t4) + b"\x00" + ots._write_att(("pending", cal))
        if url == cal + "/timestamp/" + leaf.hex():
            body = bytes([0x08, 0xF1]) + ots._varbytes(tx_prefix) + bytes([0xF0]) + ots._varbytes(tx_suffix)
            body += bytes([0x08, 0x08, 0xF0]) + ots._varbytes(b"\x03" * 32) + bytes([0x08, 0x08])
            return body + b"\x00" + ots._write_att(("bitcoin", 930000))
        raise OSError("404")

    proof, ok = ots.stamp(payload, calendars=[pool], need=1, http=http)
    assert ok == [pool] and proof.pending() == [cal] and proof.bitcoin() == []
    pending = ots.Proof.from_bytes(proof.to_bytes())
    with pytest.raises(ots.ProofError, match="pending"):
        ots.verify(pending, payload, lambda h: None)
    assert ots.upgrade(pending, http=http) == 1
    assert not ots.CALENDAR_OK.match("https://evil.example.com") and not ots.CALENDAR_OK.match("http://alice.btc.calendar.opentimestamps.org")
    done = ots.Proof.from_bytes(pending.to_bytes())
    assert done.bitcoin() == [(930000, root[::-1].hex())]
    assert ots.verify(done, payload, lambda h: (root[::-1].hex(), 1_790_003_000)) == (930000, 1_790_003_000)
    other = dhsign.seal_payload(sk, pk, b"contract", 1_790_000_001)
    with pytest.raises(ots.ProofError, match="different data"):
        ots.verify(done, other, lambda h: (root[::-1].hex(), 0))


@pytest.mark.online
def test_ots_online_block_358391():
    """Needs the internet: the example proof's root against two block explorers."""
    import anchor
    got = anchor.explorer_merkle_at(358391)
    assert got is not None and got[0] == HELLO_ROOT
    assert ots.verify(ots.Proof.from_bytes(_read("hello-world.txt.ots")), _read("hello-world.txt"),
                      anchor.explorer_merkle_at)[0] == 358391


def test_sign_hash_for_an_offline_key(tmp_path, capsys):
    """sign_hash.py signs a sealing-page code with a key folder; the signature checks against the key."""
    import sign_hash, bip340
    sk, pk = dhsign.new_key()
    d = tmp_path / "key_t"; d.mkdir()
    (d / "keyfile.json").write_text(json.dumps(dhsign.lock_key(sk, pk, "pw-for-tests")))
    code = hashlib.sha256(b"a code from the page").hexdigest()
    sig = sign_hash.main([code, "--key", str(d), "--password", "pw-for-tests"])
    assert bip340.verify(bytes.fromhex(code), pk, bytes.fromhex(sig))
    with pytest.raises(SystemExit):
        sign_hash.main(["xyz", "--key", str(d), "--password", "pw-for-tests"])


def test_web_keyfile_argon2id():
    """A key file from the sealing page (v4: Argon2id -> AES-256-GCM) opens here; a wrong password does not."""
    v = json.load(open(os.path.join(os.path.dirname(__file__), "web_keyfile_argon2id.json")))
    sk = dhsign.unlock_key(v["keyfile"], v["password"])
    assert bip340.pubkey_gen(sk).hex() == v["keyfile"]["pubkey"]
    from cryptography.exceptions import InvalidTag
    with pytest.raises(InvalidTag):
        dhsign.unlock_key(v["keyfile"], "wrong password")


def test_stamp_event_version2_vector():
    """Payload version 2 (SPEC.md, section 6.2): the fixed vector that web/sealer/dhseal.test.js also checks."""
    V = json.load(open(os.path.join(HERE, "stamp_event_vector.json")))
    sk = bytes.fromhex(V["secret_key"])
    pk = bip340.pubkey_gen(sk) if hasattr(bip340, "pubkey_gen") else None
    if pk is None:
        pk = bip340._b(bip340._mul(bip340.G, bip340._i(sk))[0])
    doc = V["document_text"].encode()
    art = bytes.fromhex(V["center_png_hex"])
    dh, ch, fp = dhsign.sha256(doc), dhsign.sha256(art), dhsign.fingerprint(pk)
    reg = dhsign.register_center(sk, pk, art)
    for c in V["cases"]:
        anc = c["anchor"]
        field = anc["height"] if anc else c["ts"]
        block = (anc["height"], bytes.fromhex(anc["hash"]), anc["time"]) if anc else None
        ev = dhsign.stamp_event(pk, dh, field, fp, ch, block)
        ser = json.dumps([0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]],
                         separators=(",", ":"), ensure_ascii=False)
        assert ser == c["serialized"], c["name"]
        assert dhsign.nostr_event_id(ev).hex() == c["event_id"], c["name"]
        p = bytes.fromhex(c["payload"])
        assert p[0] >> 4 == 2
        keyring = {fp.hex(): pk}
        hash_at = (lambda h, anc=anc: bytes.fromhex(anc["hash"]) if anc and h == anc["height"] else None)
        time_at = (lambda h, anc=anc: anc["time"] if anc and h == anc["height"] else None)
        ok, lines, _ = dhsign.verify_payload(p, doc, keyring, [reg], block_hash_at=hash_at, block_time_at=time_at)
        assert ok, lines
        assert not dhsign.verify_payload(p, doc + b"x", keyring, [reg], hash_at, time_at)[0]
        if anc:
            assert not dhsign.verify_payload(p, doc, keyring, [reg], hash_at, lambda h: anc["time"] + 1)[0]
            assert not dhsign.verify_payload(p, doc, keyring, [reg], hash_at, None)[0]
        # the signed stamp event is never taken as the key record
        se = dict(ev, id=dhsign.nostr_event_id(ev).hex(), sig=p[14:].hex())
        assert dhsign.check_registration(se) and dhsign.is_stamp_event(se)
        assert not dhsign.verify_payload(p, doc, keyring, [se], hash_at, time_at)[0]



# ---- release 0.7.11: the pages a stamped PDF shows, against the signed file inside it (pagecheck.py) ----
FIX = os.path.join(HERE, "..", "..", "tests", "pagecheck")


def _fix(name):
    return open(os.path.join(FIX, name), "rb").read()


def _seal_reader(payload_hex):
    from PIL import Image
    import sign_pdf

    def read(pic):
        try:
            w, h = int(pic["/Width"]), int(pic["/Height"])
            got, _ = dh.decode(Image.frombytes("RGB", (w, h), pic.get_data()), sign_pdf.GEOM, sign_pdf.NSYM)
            return got.hex() == payload_hex
        except Exception:
            return None
    return read


def _payload(b):
    import re
    return re.search(rb"/DigiHanPayload\s*\(([0-9a-f]{156})\)", b).group(1).decode()


def test_pagecheck_stamping_page_layout():
    import pagecheck
    doc = _fix("invoice.pdf")
    r = pagecheck.check(_fix("invoice_cover.pdf"), doc)
    assert r["status"] == "match", r["text"]
    r = pagecheck.check(_fix("invoice_cover_edited.pdf"), doc)
    assert r["status"] == "differ" and "page 2" in r["text"], r["text"]


def test_pagecheck_seal_on_the_page(tmp_path):
    import io, pagecheck, sign_pdf
    from pypdf import PdfReader, PdfWriter
    from reportlab.pdfgen import canvas
    stamped, doc = _fix("invoice_stamped.pdf"), _fix("invoice.pdf")
    read = _seal_reader(_payload(stamped))
    assert pagecheck.check(stamped, doc, read)["status"] == "match"
    assert pagecheck.check(_fix("invoice_edited.pdf"), doc, read)["status"] == "differ"
    assert pagecheck.check(stamped, doc, lambda pic: None)["status"] == "none"       # the seal picture not confirmed
    assert pagecheck.check(stamped, doc, lambda pic: False)["status"] == "differ"     # another picture in the seal's place
    # a stamp made now by sign_pdf.py, then a second page changed
    sys.path.insert(0, FIX)
    import make_fixtures
    src = tmp_path / "two.pdf"
    c = canvas.Canvas(str(src)); c.drawString(72, 700, "page one"); c.showPage(); c.drawString(72, 700, "page two"); c.save()
    art = tmp_path / "art.png"; make_fixtures.artwork(str(art))
    sk, pk = dhsign.new_key()
    reg = dhsign.register_center(sk, pk, art.read_bytes())
    st = sign_pdf.seal_pdf(str(src), str(tmp_path), None, dhsign.lock_key(sk, pk, "pw"), "pw", str(art), reg)
    fresh = open(st["sealed_path"], "rb").read()
    assert pagecheck.check(fresh, src.read_bytes(), _seal_reader(st["payload"].hex()))["status"] == "match"
    w = PdfWriter(clone_from=st["sealed_path"]); b = io.BytesIO(); c = canvas.Canvas(b); c.drawString(72, 650, "PAID"); c.save()
    w.pages[0].merge_page(PdfReader(io.BytesIO(b.getvalue())).pages[0]); out = io.BytesIO(); w.write(out)
    r = pagecheck.check(out.getvalue(), src.read_bytes(), _seal_reader(st["payload"].hex()))
    assert r["status"] == "differ" and "page 1" in r["text"], r["text"]


def test_pagecheck_changed_after_it_was_made():
    import pagecheck
    stamped = _fix("invoice_stamped.pdf")
    assert pagecheck.rewritten(stamped) is None and pagecheck.rewritten(_fix("invoice_cover.pdf")) is None
    assert pagecheck.rewritten(stamped + b"\n1 0 obj\n<< /Type /Example >>\nendobj\n") == "a part written twice"


def test_verify_pdf_reports_changed_pages():
    import subprocess
    run = lambda f: subprocess.run([sys.executable, os.path.join(os.path.dirname(HERE), "verify_pdf.py"), os.path.join(FIX, f)],
                                   capture_output=True, text=True)
    good, bad = run("invoice_cover.pdf"), run("invoice_cover_edited.pdf")
    assert good.returncode == 0 and "PAGES: Match" in good.stdout, good.stdout + good.stderr
    assert bad.returncode == 2 and "THE PAGES IN THIS PDF ARE NOT THE SIGNED FILE" in bad.stdout, bad.stdout + bad.stderr


# ---- release 0.7.12: a picture, and the files a stamped PDF carries ----
def test_pagecheck_picture_page():
    import io, pagecheck
    from pypdf import PdfReader, PdfWriter
    from reportlab.pdfgen import canvas
    jpg, png = _fix("picture.jpg"), _fix("picture.png")
    assert pagecheck.check(_fix("picture_cover.pdf"), jpg)["status"] == "match"
    assert pagecheck.check(_fix("picture_png_cover.pdf"), png)["status"] == "match"
    assert pagecheck.check(_fix("picture_cover.pdf"), png)["status"] == "differ"
    w = PdfWriter(clone_from=io.BytesIO(_fix("picture_cover.pdf"))); pg = w.pages[1]; mb = pg.mediabox
    b = io.BytesIO(); c = canvas.Canvas(b, pagesize=(float(mb.width), float(mb.height))); c.drawString(200, 400, "PAID"); c.save()
    pg.merge_page(PdfReader(io.BytesIO(b.getvalue())).pages[0]); out = io.BytesIO(); w.write(out)
    assert pagecheck.check(out.getvalue(), jpg)["status"] == "differ"
    from pypdf.generic import NameObject, NumberObject
    w = PdfWriter(clone_from=io.BytesIO(_fix("picture_cover.pdf"))); w.pages[1][NameObject("/Rotate")] = NumberObject(180); out = io.BytesIO(); w.write(out)
    assert pagecheck.check(out.getvalue(), jpg)["status"] == "differ"
    assert pagecheck.jpeg_orientation(jpg) == 1


def test_verify_pdf_attached_files(tmp_path):
    import re, subprocess, ots
    from pypdf import PdfWriter
    src = os.path.join(FIX, "picture_cover.pdf")
    payload = bytes.fromhex(re.search(rb"/DigiHanPayload\s*\(([0-9a-f]{156})\)", _fix("picture_cover.pdf")).group(1).decode())
    def made(name, files):
        w = PdfWriter(clone_from=src)
        for n, b in files:
            w.add_attachment(n, b)
        p = tmp_path / name; w.write(str(p)); return str(p)
    proof = ots.Proof(ots.payload_digest(payload)); proof.timestamp.atts.append(("pending", "https://alice.btc.calendar.opentimestamps.org"))
    run = lambda f: subprocess.run([sys.executable, os.path.join(os.path.dirname(HERE), "verify_pdf.py"), f], capture_output=True, text=True)
    good = run(made("ots.pdf", [("seal.ots", proof.to_bytes())]))
    assert good.returncode == 0 and "the time proof" in good.stdout and "only the stamp's files" in good.stdout, good.stdout + good.stderr
    extra = run(made("extra.pdf", [("notes.txt", b"hello")]))
    assert extra.returncode == 0 and "not part of the stamp: notes.txt" in extra.stdout, extra.stdout
    decoy = run(made("decoy.pdf", [("picture.jpg", b"not the picture")]))
    assert decoy.returncode == 2 and "ANOTHER FILE NAMED picture.jpg" in decoy.stdout, decoy.stdout + decoy.stderr
