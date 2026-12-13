"""DigiHan — check a stamped PDF. Needs no secret. The signer's public registration record is
attached to PDFs stamped by sign_pdf.py v0.4.3 and later; for older ones, give registration.json.

Usage:
  python verify_pdf.py SEALED.pdf [REGISTRATION.json] [--save-original]

Checks, in order:
  1. the registration record is signed by the key it names
  2. the seal printed on the page is read optically and matches the data in the file
  3. the signature in the seal matches the attached original's exact bytes, the
     stated time, the signer's key, and the registered center art
  4. the pages the PDF shows are the attached original's pages (release 0.7.11, pagecheck.py):
     only the attached file is signed, so the pages shown could be changed without touching it
--save-original writes the attached, signed original next to the stamped file so
you can open and read exactly what was signed.
"""
import argparse, hashlib, io, json, os, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pypdf import PdfReader  # noqa: E402
import digihan as dh         # noqa: E402
import dhsign                # noqa: E402
import sign_pdf              # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("sealed")
ap.add_argument("registration", nargs="?", default=None,
                help="the signer's registration.json (not needed when the PDF carries it)")
ap.add_argument("--save-original", action="store_true")
ap.add_argument("--node", action="store_true", help="take Bitcoin block data from your own bitcoin-cli "
                "(otherwise two block explorers are asked: mempool.space and blockstream.info)")
ap.add_argument("--block-hash", default=None, help="for an anchored seal: the anchored block's hash "
                "(from your own node: bitcoin-cli getblockhash HEIGHT)")
ap.add_argument("--block-time", default=None, type=int, help="for an anchored seal of version 2: the anchored "
                "block's header time, Unix seconds (from your own node: bitcoin-cli getblockheader HASH, field time)")
ap.add_argument("--ots", default=None, help="an OpenTimestamps proof (.ots) for this seal, if it is not "
                "attached to the PDF")
a = ap.parse_args()

problems = []
r = PdfReader(a.sealed)
md = r.metadata or {}
if a.registration:
    reg = json.load(open(a.registration))
    print(f"Signer (from {os.path.basename(a.registration)}): {dhsign.bech32('npub', bytes.fromhex(reg['pubkey']))}")
else:
    reg_name = md.get("/DigiHanRegistration") or sign_pdf.REG_NAME
    if reg_name not in r.attachments:
        raise SystemExit("This PDF does not carry the signer's registration record; give registration.json "
                         "after the PDF's name.")
    reg = json.loads(r.attachments[reg_name][0])
    print(f"Signer (from the registration attached to this PDF): {dhsign.bech32('npub', bytes.fromhex(reg['pubkey']))}")
if not dhsign.check_registration(reg):
    problems.append("the registration record's own signature is not valid")
    print("  registration record: NOT VALID")
else:
    print("  registration record: valid (signed by the key it names)")
pk = bytes.fromhex(reg["pubkey"])
keyring = {dhsign.fingerprint(pk).hex(): pk}

if "/DigiHanPayload" not in md:
    raise SystemExit("No DigiHan seal data found in this PDF.")
payload_meta = bytes.fromhex(md["/DigiHanPayload"])
name = md.get("/DigiHanSealedFile") or "original.pdf"
mode = "cover sheet" if "/DigiHanSealedFile" in md else "seal on page"
if name not in r.attachments:
    raise SystemExit(f"The signed original ('{name}') is not attached to this PDF.")
original = r.attachments[name][0]
print(f"Layout: {mode}; signed file attached as '{name}' "
      f"({len(original):,} bytes, sha256 {hashlib.sha256(original).hexdigest()[:16]}...)")

# optical read of the printed seal
page_no = int(md.get("/DigiHanSealPage", "1")) - 1
x_mm, y_mm, size_mm, qz = (float(v) for v in md["/DigiHanSealBox"].split(","))
page = sign_pdf.rasterize(a.sealed, page_no, 600)
px = 600 / 25.4
cx, cy = (x_mm + size_mm / 2) * px, (y_mm + size_mm / 2) * px
half = (size_mm / 2 + min(qz, 15)) * px
frame = page.crop((max(0, int(cx - half)), max(0, int(cy - half)),
                   min(page.width, int(cx + half)), min(page.height, int(cy + half))))
try:
    payload_seal, repaired = dh.decode(frame, sign_pdf.GEOM, sign_pdf.NSYM)
    print(f"Seal on page {page_no + 1}: read OK ({repaired} byte(s) repaired by error correction)")
    if payload_seal != payload_meta:
        problems.append("the printed seal and the data stored in the file disagree")
except Exception as e:
    payload_seal = None
    problems.append(f"the printed seal could not be read ({type(e).__name__})")
    print("Seal on page: could not be read")

payload = payload_seal or payload_meta
def block_at(h):
    if a.block_hash:
        return dhsign.block_hash_bytes(a.block_hash)
    import anchor
    if a.node:
        return anchor.node_hash_at(h)
    b = anchor.explorer_hash_at(h)
    if b is not None:
        print(f"  block {h}: hash from mempool.space and blockstream.info ({b.hex()[:16]}...). For full "
              f"independence, compare it with your own node: bitcoin-cli getblockhash {h}")
    return b
def block_time_at(h):                       # version 2 anchored seals: the block header's time (SPEC.md, 6.2)
    if a.block_time is not None:
        return a.block_time
    if a.block_hash:
        return None
    import anchor
    got = anchor.node_merkle_at(h) if a.node else anchor.explorer_merkle_at(h)
    return got[1] if got else None
if len(r.attachments[name]) > 1:            # 0.7.12: more than one file under that name: the one the signature covers
    for cand in r.attachments[name]:
        if dhsign.verify_payload(payload, cand, keyring, [reg], block_hash_at=block_at, block_time_at=block_time_at)[0]:
            original = cand
            break
ok, lines, _ = dhsign.verify_payload(payload, original, keyring, [reg], block_hash_at=block_at, block_time_at=block_time_at)
for l in lines:
    print("  " + l)
seal_fp = dhsign.parse_payload(payload)["fp"].hex()
if not ok and seal_fp not in keyring:
    problems.append(f"this seal was made by a different key (fingerprint {seal_fp}) "
                    f"than the registration you supplied ({dhsign.fingerprint(pk).hex()})")
elif not ok:
    problems.append("the signature does not match the attached file, time, key or center art")

# no later than: an OpenTimestamps proof, attached as seal.ots or given with --ots
import ots, timestamp     # noqa: E402
proof_bytes = open(a.ots, "rb").read() if a.ots else None
if proof_bytes is None:
    for nm in [ots.attach_name()] + [n for n in r.attachments if n != ots.attach_name()]:
        if nm in r.attachments and ots.is_proof(r.attachments[nm][0]):
            proof_bytes = r.attachments[nm][0]
            break
later = None
if proof_bytes is None:
    print("  TIME (no later than): no OpenTimestamps proof attached")
elif ok:
    try:
        later = timestamp.check(ots.Proof.from_bytes(proof_bytes), payload, a.node, say=lambda m: print("  " + m))
    except ots.ProofError as e:
        print(f"  TIME (no later than): the attached proof cannot be read — {e}")

if later and dhsign.parse_payload(payload)["flags"] & dhsign.FLAG_ANCHOR and later[0] < dhsign.parse_payload(payload)["ts"]:
    problems.append(f"the time proofs contradict each other: anchored to block {dhsign.parse_payload(payload)['ts']}, "
                    f"but timestamped at the lower block number {later[0]}")

if mode == "cover sheet":
    print(f"E-signature inside the attached file: {sign_pdf.esig_status(original)}")

# the pages this PDF shows, against the signed file's pages (release 0.7.11): only the attached file is signed, so
# the pages shown can be changed without touching the seal or the attached file
import pagecheck          # noqa: E402
from PIL import Image     # noqa: E402
def seal_image(pic):      # is this picture (in the seal's place) the seal? True, False, or None (cannot be read)
    try:
        w, h = int(pic["/Width"]), int(pic["/Height"])
        im_mode = {"/DeviceRGB": "RGB", "/DeviceGray": "L"}.get(pic.get("/ColorSpace"))
        if im_mode is None or int(pic.get("/BitsPerComponent", 8)) != 8:
            return None
        got, _ = dh.decode(Image.frombytes(im_mode, (w, h), pic.get_data()).convert("RGB"), sign_pdf.GEOM, sign_pdf.NSYM)
        return got == payload_meta
    except Exception:
        return None
pages = pagecheck.check(open(a.sealed, "rb").read(), original, seal_image) if ok else None
if pages:
    print(f"  PAGES: {pages['text']}")
    for n in pages["notes"]:
        print(f"         {n}")

# the files this PDF carries, which a PDF viewer lists (release 0.7.12): the stamp's own are the signed file, the
# signer's registration record and the stamp record (signed by this public key), the seal's artwork (its hash is in
# the registration), the time proof (over this seal's data), and for the seal on the page, files the signed PDF itself
# carries. Anything else is named; another file under the signed file's name means a viewer may open the wrong one.
decoys = []
if ok:
    import hashlib, io as _io             # noqa: E402
    sha = lambda b: hashlib.sha256(b).digest()
    listed = pagecheck.attached_files(r)
    try:
        own = pagecheck.attached_files(PdfReader(_io.BytesIO(original))) if original[:5] == b"%PDF-" else []
    except Exception:
        own = []
    events, centers = {}, {dhsign.reg_tag(reg, "center_hash")}
    for i, (n, b) in enumerate(listed):
        if b and b[:1] == b"{":
            try:
                ev = json.loads(b)
                if isinstance(ev, dict) and ev.get("pubkey") == reg["pubkey"] and dhsign.check_registration(ev):
                    events[i] = ev
                    centers.add(dhsign.reg_tag(ev, "center_hash"))
            except Exception:
                pass
    signed_sha, payload_sha = sha(original), sha(payload)
    signed_names = {n for n, b in listed if b is not None and sha(b) == signed_sha}
    kinds, other = [], []
    def proof_of_this_seal(b):
        try:
            return ots.is_proof(b) and ots.Proof.from_bytes(b).digest == payload_sha
        except Exception:
            return False
    def add(w):
        if w not in kinds:
            kinds.append(w)
    for i, (n, b) in enumerate(listed):
        if b is None:
            other.append(f"{n} (unreadable)")
            continue
        if sha(b) == signed_sha:
            add("the signed file")
        elif i in events:
            add("the stamp record" if (dhsign.reg_tag(events[i], "d") or "").startswith("digihan-stamp:") else "the signer's registration record")
        elif sha(b).hex() in centers:
            add("the seal's artwork")
        elif proof_of_this_seal(b):
            add("the time proof")
        elif any(on == n and ob == b for on, ob in own):
            add("the signed file's own attached files")
        elif n in signed_names or n == name:
            decoys.append(f"{n} ({len(b)} bytes)")
        else:
            other.append(f"{n} ({len(b)} bytes)")
    if decoys:
        print(f"  FILES: another file is attached under the signed file's name, and it is NOT the signed file: {', '.join(decoys)}")
    elif other:
        print(f"  FILES: also attached, and not part of the stamp: {', '.join(other)}")
    else:
        print(f"  FILES: only the stamp's files: {', '.join(kinds)}")

if a.save_original:
    out = os.path.splitext(a.sealed)[0] + "_signed_original.pdf"
    if os.path.exists(out):
        print(f"(not saved: {out} already exists)")
    else:
        open(out, "wb").write(original)
        print(f"Saved what was signed: {out}")

print()
if problems:
    print("RESULT: NOT VALID")
    for p in problems:
        print(f"  - {p}")
    sys.exit(1)
f = dhsign.parse_payload(payload)
if decoys:
    print(f"RESULT: THIS PDF CARRIES ANOTHER FILE NAMED {decoys[0].rsplit(' (', 1)[0]} THAT IS NOT THE SIGNED FILE.")
    print("        The signature is valid for the signed file attached inside it, but a PDF viewer may open the other one.")
    print("        Read the signed file (--save-original writes it out).")
    sys.exit(2)
if pages and pages["status"] == "differ":
    print("RESULT: THE PAGES IN THIS PDF ARE NOT THE SIGNED FILE.")
    print("        The signature is valid for the attached file, but the pages this PDF shows are not that file's pages.")
    print("        Read the attached file (--save-original writes it out), not the pages in this PDF.")
    sys.exit(2)
print("RESULT: VALID — the attached file is exactly what this public key's private key signed.")
when = lambda t: time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(t))
if f["flags"] & dhsign.FLAG_ANCHOR and later:          # a bookended seal: both ends proven
    print(f"        Sometime between and including Block {f['ts']:,} and Block {later[0]:,} (Bitcoin), both proven:")
    print(f"        the block anchor for Block {f['ts']:,}, OpenTimestamps for Block {later[0]:,} (mined {when(later[1])}).")
elif f["flags"] & dhsign.FLAG_ANCHOR:
    print(f"        Made no earlier than Bitcoin block {f['ts']:,} (proven: the block's hash is signed).")
else:
    print(f"        Time stated by the signer: {when(f['ts'])} (not proven).")
if later and not f["flags"] & dhsign.FLAG_ANCHOR:
    print(f"        Made no later than Bitcoin block {later[0]:,}, mined {when(later[1])} (proven: OpenTimestamps).")
if pages and pages["status"] == "match":
    print("        The pages this PDF shows are the signed file's pages (see PAGES above).")
else:
    print("        The pages this PDF shows were not confirmed against the signed file: read the attached file.")
print("        Read the attached file: it is exactly what was signed.")
