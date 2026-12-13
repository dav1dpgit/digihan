"""DigiHan — check a stamped PDF. Needs no secret. The signer's public registration record is
attached to PDFs stamped by sign_pdf.py v0.4.3 and later; for older ones, give registration.json.

Usage:
  python verify_pdf.py SEALED.pdf [REGISTRATION.json] [--save-original] [--declaration FILE] [--notaries FILE]
                       [--notice FILE ...]

Checks, in order:
  1. the registration record is signed by the key it names
  2. the seal printed on the page is read optically and matches the data in the file
  3. the signature in the seal matches the attached original's exact bytes, the
     stated time, the signer's key, and the registered center art
  4. the pages the PDF shows are the attached original's pages (release 0.7.11, pagecheck.py):
     only the attached file is signed, so the pages shown could be changed without touching it
  5. (release 0.8.0, notary.py, SPEC.md section 15) a registered seal: the notary's ring around the seal, against
     the declaration file it signs (attached, or given with --declaration); a notarized document: the certificate
     PDF a notary stamped, with the person's stamped record inside it, checked at both levels. Who is a notary
     comes only from the public registry of notaries or digihan.org's sample list, given with --notaries.
  6. (release 0.11.0, SPEC.md sections 16 and 17) later notices: a cancellation of the seal (signed by its own
     private key, or listed on the public registry of notaries) or of its registration (signed by the notary named
     in the declaration), and a replacement notice (a later stamp, by the same public key, that replaces this one).
     They are published on Nostr relays, which this tool does not read: give them with --notice (each a JSON file).
     A cancelled seal's stamp counts only when an OpenTimestamps proof puts it in a Bitcoin block mined before the
     cancellation's time. A replacement notice attached to this PDF says which earlier stamp this one replaces.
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
ap.add_argument("--declaration", default=None, help="for a registered seal: the declaration file the notary's ring "
                "signs, if it is not attached to the PDF")
ap.add_argument("--notaries", default=None, help="who is a notary: digihan.org's sample list (registry.json) or the "
                "public registry of notaries (its Nostr event, as JSON)")
ap.add_argument("--notice", action="append", default=[], help="a cancellation or a replacement notice (a Nostr event, "
                "as JSON), from the relays or from whoever gave it to you; may be given more than once")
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
import pagecheck          # noqa: E402
from PIL import Image     # noqa: E402
pdf_bytes = open(a.sealed, "rb").read()
if len(set(pagecheck.payloads(pdf_bytes))) > 1:   # 0.8.0, as the scanner (0.7.11): one set read here, another a viewer goes by
    raise SystemExit("RESULT: THIS PDF HOLDS MORE THAN ONE SET OF SEAL DATA. A PDF changed after it was made can hold one set "
                     "a checker reads and another a PDF viewer goes by. Do not rely on this PDF.")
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
def read_seal(img):
    try:
        return dh.decode(img, sign_pdf.GEOM, sign_pdf.NSYM)
    except Exception:
        # release 0.9.0: a registered seal has the notary's ring around it, which a reader takes for the seal's rim;
        # the seal inside is read with everything outside its rim made white (the ring is read on its own below)
        import numpy as _np
        a = _np.asarray(img.convert("L")).copy(); hh, ww = a.shape; yy, xx = _np.mgrid[0:hh, 0:ww]
        r = (sign_pdf.GEOM.r_rim_out + 0.6) * px
        a[((xx - (cx - max(0, int(cx - half)))) ** 2 + (yy - (cy - max(0, int(cy - half)))) ** 2) > r * r] = 255
        return dh.decode(Image.fromarray(a), sign_pdf.GEOM, sign_pdf.NSYM)
try:
    payload_seal, repaired = read_seal(frame)
    print(f"Seal on page {page_no + 1}: read OK ({repaired} byte(s) repaired by error correction)")
    if payload_seal != payload_meta:
        problems.append("the printed seal and the data stored in the file disagree")
except Exception as e:
    payload_seal = None
    problems.append(f"the printed seal could not be read ({type(e).__name__})")
    print("Seal on page: could not be read")

payload = payload_seal or payload_meta

# release 0.8.0: a registered seal's notary ring, drawn around the seal or kept in the file (DigiHanRegistrationRing);
# never two different ones. It is checked against its declaration further on (notary.py).
import notary             # noqa: E402
rings = sorted(set(pagecheck.payloads(pdf_bytes, "DigiHanRegistrationRing")))
ring_meta = bytes.fromhex(rings[0]) if len(rings) == 1 and rings[0] != "unreadable" else None
if rings and ring_meta is None:
    problems.append("this PDF holds more than one notary's ring, or one that cannot be read")
try:
    ring_drawn, _ = dh.decode(frame, notary.REG_GEOM, sign_pdf.NSYM)
    if ring_drawn == payload or dhsign.parse_payload(ring_drawn)["flags"] != 0:
        ring_drawn = None
except Exception:
    ring_drawn = None
if ring_drawn and ring_meta and ring_drawn != ring_meta:
    problems.append("the notary's ring drawn on the page and the ring stored in the file disagree")
ring = ring_drawn or ring_meta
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
from PIL import Image     # noqa: E402
def seal_image_of(want):  # is this picture (in the seal's place) the seal? True, False, or None (cannot be read)
    def test(pic):
        try:
            w, h = int(pic["/Width"]), int(pic["/Height"])
            im_mode = {"/DeviceRGB": "RGB", "/DeviceGray": "L"}.get(pic.get("/ColorSpace"))
            if im_mode is None or int(pic.get("/BitsPerComponent", 8)) != 8:
                return None
            got, _ = dh.decode(Image.frombytes(im_mode, (w, h), pic.get_data()).convert("RGB"), sign_pdf.GEOM, sign_pdf.NSYM)
            return got == want
        except Exception:
            return None
    return test
seal_image = seal_image_of(payload_meta)
pages = pagecheck.check(pdf_bytes, original, seal_image) if ok else None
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
    def own_declaration(b):           # 0.8.0: the declaration the notary's ring signs, for this public key
        return ring is not None and notary.is_declaration(b) and notary.check_registration(ring, b, pk)["ok"]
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
            dd_ = dhsign.reg_tag(events[i], "d") or ""
            add("the stamp record" if dd_.startswith("digihan-stamp:") else "the replacement notice" if dd_.startswith("digihan-replaces:")
                else "the cancellation" if dd_.startswith("digihan-cancel:") else "the signer's registration record")
        elif sha(b).hex() in centers:
            add("the seal's artwork")
        elif proof_of_this_seal(b):
            add("the time proof")
        elif own_declaration(b):
            add("the notary's declaration")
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

# release 0.8.0: a registered seal (the notary's ring around the seal), and a notarized document (the certificate PDF
# a notary stamped, carrying the person's stamped record). Who is a notary comes only from --notaries.
day = lambda t: time.strftime("%Y-%m-%d", time.gmtime(t))
notaries, samples, notary_list_from, registry_cancelled = None, {}, None, None
if a.notaries:
    nl = json.load(open(a.notaries))
    if isinstance(nl, dict) and isinstance(nl.get("entries"), dict):
        samples, notary_list_from = nl["entries"], "digihan.org's sample list"
    else:
        rr = notary.read_registry(nl, notary.PROVIDER)          # 0.11.0: with its "cancelled" list
        notaries, registry_cancelled = (rr["notaries"], rr["cancelled"]) if rr else (None, None)
        notary_list_from = "the public registry of notaries" if notaries is not None else None
        if notaries is None:
            print(f"  NOTARIES: {os.path.basename(a.notaries)} is not the public registry of notaries signed by the provider's public key")
def notary_line(pub_hex, t, dated):
    st, e = notary.notary_status(pub_hex, t, notaries, samples)
    e = e or {}
    who = ", ".join(x for x in [e.get("name"), "commission " + e["commission"] if e.get("commission") else "", e.get("jurisdiction")] if x)
    if st == "enrolled":
        print(f"  NOTARY: on the public registry of notaries: {who}")
    elif st == "sample":
        print(f"  NOTARY: on digihan.org's sample list: {who} (an example)")
    elif st == "lapsed":
        print(f"  NOTARY: NOT commissioned: {who}; commission ends {e.get('commission_expires', '?')}, and {dated} {day(t)}")
    elif notary_list_from:
        print(f"  NOTARY: not on {notary_list_from}: NOT confirmed")
    else:
        print("  NOTARY: NOT confirmed: give the public registry of notaries or digihan.org's sample list with --notaries")
    return st, who
reg_out = nz_out = None
notary_st = notary_who = None
if ok:
    f0 = dhsign.parse_payload(payload)
    if ring:
        decl = open(a.declaration, "rb").read() if a.declaration else next((b for _, b in pagecheck.attached_files(r) if b and notary.is_declaration(b)), None)
        if decl is None:
            print("  REGISTERED: the notary's ring around the seal was NOT checked: the declaration file is not attached; give it with --declaration")
            reg_out = {"ok": None}
        else:
            ctr = dhsign.reg_tag(reg, "center_hash") if f0["flags"] & dhsign.FLAG_CENTER else None
            reg_out = notary.check_registration(ring, decl, pk, ctr, None if f0["flags"] & dhsign.FLAG_ANCHOR else f0["ts"])
            if reg_out["ok"]:
                dd = reg_out["decl"]
                print(f"  REGISTERED: the notary's ring matches its declaration: this public key and artwork, registered to {dd.get('name')} on {day(dd['time'])}")
                notary_st, notary_who = notary_line(dd["notary"]["public_key"], dd["time"], "the registration is dated")
            else:
                print(f"  REGISTERED: the notary's ring does NOT match: {' '.join(reg_out['problems'])}")
    if original[:5] == b"%PDF-":
        bt = block_time_at(f0["ts"]) if f0["flags"] & dhsign.FLAG_ANCHOR else None
        if not (f0["flags"] & dhsign.FLAG_ANCHOR and bt is None):
            nz_out = notary.check_notarized(original, pk, f0["ts"], bt, block_at, block_time_at)
        if nz_out is not None:
            per, facts = nz_out["person"], nz_out["facts"]
            if per:
                pw = (f"no earlier than Bitcoin block {per['ts']:,}" if dhsign.parse_payload(per["payload"])["flags"] & dhsign.FLAG_ANCHOR
                      else time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(per["ts"])))
                nz_out["pages"] = pagecheck.check(per["record"], per["doc"], seal_image_of(per["payload"]))
            if nz_out["ok"]:
                print(f"  NOTARIZED: {facts.get('signer_name') or 'the signer'}'s seal, stamped {pw}, over {per['doc_name']}, "
                      f"on the record attached to the certificate; the record's pages: {nz_out['pages']['text']}")
                rg = nz_out.get("registration")
                if rg and rg["ok"]:
                    rst, _ = notary.notary_status(rg["decl"]["notary"]["public_key"], rg["decl"]["time"], notaries, samples)
                    rwho = {"enrolled": "on the public registry of notaries", "sample": "on digihan.org's sample list (an example)",
                            "lapsed": "NOT commissioned then"}.get(rst, "NOT confirmed")
                    print(f"  NOTARIZED: the person's seal is registered{' to ' + rg['decl']['name'] if rg['decl'].get('name') else ''} "
                          f"by {rg['decl']['notary'].get('name')} on {day(rg['decl']['time'])}; that notary: {rwho}")
                elif rg:
                    print("  NOTARIZED: the person's seal has a notary's ring, without its declaration: not checked")
            else:
                print(f"  NOTARIZED: does NOT check out: {' '.join(nz_out['problems'])}")
            notary_st, notary_who = notary_line(pk.hex(), bt if bt is not None else f0["ts"], "the notary's seal is dated")

# release 0.11.0: later notices (SPEC.md sections 16 and 17): cancellations and replacements, from --notice files,
# the registry's "cancelled" list and the files attached here. A cancellation counts against this stamp unless the
# OpenTimestamps proof puts the stamp in a block mined before the cancellation's time.
later_out, own_repl = None, []
if ok:
    notice_events = []
    for fn in a.notice:
        try:
            ev = json.load(open(fn))
        except Exception:
            ev = None
        if notary.read_cancellation(ev) or notary.read_replacement(ev):
            notice_events.append(ev)
        else:
            print(f"  LATER: {os.path.basename(fn)} is not a DigiHan cancellation or replacement notice with a valid signature")
    for _, b in pagecheck.attached_files(r):
        if b and b[:1] == b"{":
            try:
                ev = json.loads(b)
            except Exception:
                continue
            if isinstance(ev, dict) and (notary.read_cancellation(ev) or notary.read_replacement(ev)):
                notice_events.append(ev)
    doc_sha = hashlib.sha256(original).hexdigest()
    for ev in notice_events:                       # this stamp's own replacement notice: it names what it replaces
        rp = notary.read_replacement(ev)
        if rp and rp["by"] == pk.hex() and rp["document"] == doc_sha and not any(x["ev"]["id"] == ev["id"] for x in own_repl):
            own_repl.append(rp)
    for rp in own_repl:
        for x in rp["replaces"]:
            print(f"  REPLACES: this stamp says it replaces an earlier stamp by this public key: {x['name'] or 'a document'} "
                  f"(sha256 {x['sha'][:16]}...){'; why: ' + rp['reason'] if rp['reason'] else ''}")
    decl_l = None
    if ring:
        decl_l = open(a.declaration, "rb").read() if a.declaration else next((b for _, b in pagecheck.attached_files(r) if b and notary.is_declaration(b)), None)
    later_out = notary.later_notices(pk.hex(), doc_sha, decl_l, later[1] if later else None, notice_events, registry_cancelled)
    why_t = {"lost": "its private key, or a copy of it, was lost", "stolen": "its private key was stolen or exposed", "retired": "no longer used", "other": "no reason given"}
    by_t = {"owner": "by the seal's own private key", "notary": "by the notary who registered it", "registry": "on the public registry of notaries"}
    sc, rc = later_out["seal"], later_out["registration"]
    if sc:
        print(f"  CANCELLED: this seal was cancelled {by_t[sc['by']]}, not to be trusted from {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(sc['from']))} "
              f"({why_t[sc['reason']]}). " + ("This stamp is proven made before then (OpenTimestamps), so it stands." if sc["before"]
              else "Nothing proves this stamp was made before then."))
    if rc:
        print(f"  REGISTRATION CANCELLED: {by_t[rc['by']]}, from {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(rc['from']))} "
              f"({why_t[rc['reason']]}). " + ("This stamp is proven made before then (OpenTimestamps)." if rc["before"]
              else "Nothing proves this stamp was made before then."))
    for x in later_out["replaced_by"]:
        print(f"  REPLACED: a later stamp by this public key replaces this one: document sha256 {x['document'][:16]}..., "
              f"notice signed {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(x['at']))}{'; why: ' + x['reason'] if x['reason'] else ''}")
    if not a.notice and not (sc or rc or later_out["replaced_by"]):
        print("  LATER: no cancellation or replacement notice given (they are published on Nostr relays; the scanner reads them; "
              "give them here with --notice)")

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
if later_out and later_out["seal"] and not later_out["seal"]["before"]:
    print("RESULT: THIS SEAL WAS CANCELLED. Its signature is valid, but its owner (or the provider) said not to trust its stamps from")
    print(f"        {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(later_out['seal']['from']))}, and nothing proves this stamp was made before then.")
    sys.exit(2)
if reg_out and reg_out["ok"] is False:
    print("RESULT: THE NOTARY'S RING DOES NOT MATCH THIS SEAL.")
    for p in reg_out["problems"]:
        print(f"  - {p}")
    sys.exit(2)
if nz_out and not nz_out["ok"]:
    print("RESULT: THIS NOTARIZED DOCUMENT DOES NOT CHECK OUT.")
    for p in nz_out["problems"]:
        print(f"  - {p}")
    sys.exit(2)
if nz_out and nz_out.get("pages") and nz_out["pages"]["status"] == "differ":
    print("RESULT: THE PAGES OF THE NOTARIZED RECORD ARE NOT THE SIGNED DOCUMENT.")
    print("        Both seals are valid for the files inside, but the record's pages are not the document's pages.")
    sys.exit(2)
if notary_st == "lapsed":
    print("RESULT: THE NOTARY WAS NOT COMMISSIONED AT THE TIME" + (" OF THE REGISTRATION." if reg_out else " OF THIS SEAL."))
    sys.exit(2)
if later_out and later_out["registration"] and not later_out["registration"]["before"] and reg_out and reg_out["ok"]:
    print("RESULT: VALID SIGNATURE, BUT THE SEAL'S REGISTRATION WAS CANCELLED from "
          f"{time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(later_out['registration']['from']))}, and nothing proves this stamp was made before then.")
    print("        Do not rely on it as a registered seal.")
    sys.exit(2)
if later_out and later_out["replaced_by"]:
    print("RESULT: VALID SIGNATURE, BUT REPLACED BY A LATER STAMP from the same public key (see REPLACED above).")
    print("        Ask for the later stamped file.")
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
for rp in own_repl:                                     # 0.11.0
    print(f"        It replaces an earlier stamp by this public key: {', '.join(x['name'] or x['sha'][:16] + '...' for x in rp['replaces'])} (see REPLACES above).")
if later_out and later_out["seal"] and later_out["seal"]["before"]:
    print("        Its seal was cancelled later; this stamp is proven made before the cancellation (see CANCELLED above).")
confirmed = notary_st in ("enrolled", "sample")
if reg_out and reg_out["ok"]:
    dd = reg_out["decl"]
    print(f"        Registered seal of {dd.get('name')}: " + (f"the notary {notary_who} registered this public key on {day(dd['time'])}." if confirmed
          else "the notary is NOT confirmed (see NOTARY above), so the declaration is only what its maker wrote."))
elif reg_out:
    print("        A notary's ring is around the seal; it was not checked (no declaration file).")
if nz_out and nz_out["ok"]:
    facts = nz_out["facts"]
    print(f"        Notarized: " + (f"the notary {notary_who} certified that {facts.get('signer_name')} appeared in person and acknowledged "
          f"{nz_out['person']['doc_name']}, on {day(facts['time'])}." if confirmed
          else "both seals are valid, but the notary is NOT confirmed (see NOTARY above), so the certificate is only what its maker wrote."))
