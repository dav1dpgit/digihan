"""DigiHan registered seals and notarized documents (release 0.8.0). SPEC.md section 15; the same rules as
web/scanner/notary.js.

A registered seal is an ordinary seal with the notary's ring around it: an ordinary 78-byte payload in which the
notary's private key signs the person's declaration file (digihan-declaration-v1). check_registration checks that
ring against the declaration, and the declaration against the seal inside the ring.

A notarized document is two stamps, one inside the other: the person stamps the document; the notary stamps a
certificate PDF that carries the person's stamped PDF, attached unchanged, and the certificate's facts
(digihan-certificate-v1). check_notarized opens the certificate and checks the person's level and the facts.

Who is a notary comes only from outside the files: the public registry of notaries (a Nostr event signed by the
provider's public key, verify_registry) or, for the examples, digihan.org's sample list. notary_status says which.
"""
import io, json, re, time

import bip340
import dhsign
import digihan as dh
import pagecheck

REG_GEOM = dh.Geometry(58.2, 4, 0.6)    # the notary's ring around a registered seal (the seal inside: Geometry(45, 5, 0.6))

PROVIDER = None                 # the provider's public key (hex) that signs the registry of notaries: not published yet
_hex = lambda s, n: isinstance(s, str) and len(s) == n and re.fullmatch(r"[0-9a-f]+", s) is not None


def _json(b):
    try:
        o = json.loads(b.decode("utf-8"))
        return o if isinstance(o, dict) else None
    except Exception:
        return None


def is_declaration(b):
    o = _json(b) if b and b[:1] == b"{" else None
    return bool(o) and o.get("format") == "digihan-declaration-v1"


def is_certificate(b):
    o = _json(b) if b and b[:1] == b"{" else None
    return bool(o) and o.get("format") == "digihan-certificate-v1"


def challenge_message(challenge, person_pub, notary_pub, t):
    """What the person's private key signs for the notary's challenge (SPEC.md 15.2)."""
    return bip340.tagged_hash("DigiHan/challenge", challenge + person_pub + notary_pub + int(t).to_bytes(5, "big"))


def check_registration(ring, decl, seal_pub, center=None, seal_ts=None):
    """ring: the notary's 78 bytes; decl: the declaration file's bytes; seal_pub, center (hex or None), seal_ts (its
    stated time, or None when it is tied to a Bitcoin block): the seal inside the ring, as already checked.
    Returns {ok, problems, decl, notary_pub, time}."""
    problems, out = [], {"ok": False, "problems": [], "decl": None, "notary_pub": None, "time": None}
    out["problems"] = problems
    d = _json(decl) if decl else None
    if not d or d.get("format") != "digihan-declaration-v1":
        problems.append("The declaration file could not be read as a DigiHan declaration.")
        return out
    out["decl"] = d
    n = d.get("notary") or {}
    if d.get("act") != "registration" or not _hex(d.get("public_key"), 64) or not _hex(n.get("public_key") or "", 64) \
            or not isinstance(d.get("time"), int) or isinstance(d.get("time"), bool):
        problems.append("The declaration is missing a public key, the notary's public key or the time.")
        return out
    npub = bytes.fromhex(n["public_key"]); out["notary_pub"] = npub; out["time"] = d["time"]
    f = dhsign.parse_payload(ring)
    if f["fp"] != dhsign.fingerprint(npub):
        problems.append("The notary's ring was not signed with the public key the declaration names for the notary.")
    else:
        ok, _, _ = dhsign.verify_payload(ring, decl, {f["fp"].hex(): npub}, [])
        if not ok:
            problems.append("The notary's signature does not match this declaration.")
        if f["flags"] != 0:
            problems.append("The notary's ring is not a registration ring.")
        if f["ts"] != d["time"]:
            problems.append("The ring's time is not the declaration's time.")
    if d["public_key"] != seal_pub.hex():
        problems.append("The declaration names another public key than this seal's.")
    if center and d.get("artwork_sha256") != center:
        problems.append("The declaration names other artwork than this seal's.")
    if seal_ts is not None and seal_ts + 3600 < d["time"]:
        problems.append("The seal's stated time is before the notary registered it, so the stated time is wrong.")
    if not _hex(d.get("challenge") or "", 64) or not _hex(d.get("challenge_sig") or "", 128) or not bip340.verify(
            challenge_message(bytes.fromhex(d["challenge"]), bytes.fromhex(d["public_key"]), npub, d["time"]),
            bytes.fromhex(d["public_key"]), bytes.fromhex(d["challenge_sig"])):
        problems.append("The notary's challenge was not signed by the declaration's public key.")
    out["ok"] = not problems
    return out


def verify_registry(ev, provider_hex):
    """The public registry of notaries: a Nostr event (kind 30078, d tag "digihan-notaries") signed by the provider's
    public key, content {"format": "digihan-notaries-v1", "notaries": [...]}. The list, or None."""
    if not ev or not provider_hex or ev.get("pubkey") != provider_hex or ev.get("kind") != 30078 \
            or dhsign.reg_tag(ev, "d") != "digihan-notaries" or not dhsign.check_registration(ev):
        return None
    c = _json((ev.get("content") or "").encode())
    return c["notaries"] if c and c.get("format") == "digihan-notaries-v1" and isinstance(c.get("notaries"), list) else None


def notary_status(pub_hex, t, notaries, samples):
    """Is this public key a notary at time t? notaries: the registry's list (or None); samples: digihan.org's sample
    list entries ({fp: {pubkey, notary: {...}}}). -> (status, entry): enrolled, sample, lapsed or unknown."""
    day = time.strftime("%Y-%m-%d", time.gmtime(t))
    in_dates = lambda e: (not e.get("enrolled") or day >= str(e["enrolled"])[:10]) and \
        (not e.get("commission_expires") or day <= e["commission_expires"])
    for e in notaries or []:
        if isinstance(e, dict) and e.get("public_key") == pub_hex and e.get("status") != "suspended":
            return ("enrolled" if in_dates(e) else "lapsed"), e
    s = (samples or {}).get(dhsign.fingerprint(bytes.fromhex(pub_hex)).hex())
    if s and s.get("pubkey") == pub_hex and s.get("notary"):
        return ("sample" if in_dates(s["notary"]) else "lapsed"), dict(s["notary"], public_key=pub_hex)
    return "unknown", None


def _attached(b):
    from pypdf import PdfReader
    return pagecheck.attached_files(PdfReader(io.BytesIO(b)))


def check_notarized(cert, notary_pub, notary_ts, block_time=None, block_hash_at=None, block_time_at=None):
    """The certificate PDF a notary stamped (the signed file of the notary's seal), checked inside. notary_pub,
    notary_ts: the notary's seal, already checked; block_time: the Bitcoin block's time when that seal is tied to
    one (notary_ts is then its height). block_hash_at, block_time_at: for a person's seal tied to a Bitcoin block (as
    for dhsign.verify_payload). Returns {ok, problems, facts, person} or None if the file is not a notarial
    certificate. person: {pub, payload, ts, doc_name, doc, record}."""
    try:
        files = _attached(cert)
    except Exception:
        return None
    fe = next((b for _, b in files if b and is_certificate(b)), None)
    if fe is None:
        return None
    facts, problems = _json(fe), []
    out = {"ok": False, "problems": problems, "facts": facts, "person": None, "registration": None}
    nf = facts.get("notary") or {}
    if nf.get("public_key") != notary_pub.hex():
        problems.append("The certificate names another notary than the one whose seal is on it.")
    if facts.get("in_person") is not True:
        problems.append("The certificate does not say that the signer appeared in person.")
    anch = block_time is not None
    at = block_time if anch else notary_ts
    ft = facts.get("time")
    if not isinstance(ft, int) or isinstance(ft, bool) or abs(ft - at) > (10800 if anch else 3600):
        problems.append("The certificate's time is not the time of the notary's seal.")
    rec = None
    want = facts.get("record_sha256") or ""
    if _hex(want, 64):
        rec = next((b for _, b in files if b and dhsign.sha256(b).hex() == want), None)
    if rec is None:
        problems.append("The record the certificate names is not attached to it.")
        return out
    sets = sorted(set(pagecheck.payloads(rec)))
    if len(sets) != 1 or not _hex(sets[0], 156):
        problems.append("The attached record is not a stamped file with one seal.")
        return out
    payload = bytes.fromhex(sets[0]); f = dhsign.parse_payload(payload)
    try:
        inner = _attached(rec)
    except Exception:
        inner = []
    regs = []
    for _, b in inner:
        ev = _json(b) if b and b[:1] == b"{" else None
        if ev and ev.get("pubkey") and ev.get("sig"):
            try:
                if dhsign.check_registration(ev):
                    regs.append(ev)
            except Exception:
                pass
    person = None
    for ph in dict.fromkeys(e["pubkey"] for e in regs):
        pub = bytes.fromhex(ph)
        if dhsign.fingerprint(pub) != f["fp"]:
            continue
        for n, b in inner:
            res = dhsign.verify_payload(payload, b, {f["fp"].hex(): pub}, regs, block_hash_at, block_time_at) if b else (False, [], None)
            if res[0]:
                person = {"pub": pub, "payload": payload, "ts": f["ts"], "doc_name": n, "doc": b, "record": rec, "reg": res[2]}
                break
        if person:
            break
    if person is None:
        problems.append("The person's seal on the attached record does not check out against the file inside it.")
        return out
    out["person"] = person
    if any(n == person["doc_name"] and b is not None and b != person["doc"] for n, b in inner):
        problems.append(f"The record carries another file named {person['doc_name']} that is not the signed file.")
    # release 0.9.0: a record stamped with a registered seal carries the notary's ring and, if the person chose, the
    # declaration: checked as for any registered seal (SPEC.md 15.3); a ring without its declaration is not checked
    rings = sorted(set(pagecheck.payloads(rec, "DigiHanRegistrationRing")))
    if rings:
        d = next((b for _, b in inner if b and is_declaration(b)), None)
        if len(rings) != 1 or not _hex(rings[0], 156):
            problems.append("The record holds more than one notary's ring, or one that cannot be read.")
        elif d is None:
            out["registration"] = {"ok": None, "problems": [], "decl": None, "ring": bytes.fromhex(rings[0])}
        else:
            ctr = dhsign.reg_tag(person["reg"], "center_hash") if person.get("reg") else None
            out["registration"] = check_registration(bytes.fromhex(rings[0]), d, person["pub"], ctr,
                                                     None if f["flags"] & dhsign.FLAG_ANCHOR else f["ts"])
            if not out["registration"]["ok"]:
                problems.append("The notary's ring on the person's seal does not match its declaration: " + " ".join(out["registration"]["problems"]))
    if facts.get("signer_public_key") != person["pub"].hex():
        problems.append("The certificate names another signer than the person whose seal is on the record.")
    if facts.get("record_stamped_at") != person["ts"]:
        problems.append("The certificate gives another time for the person's stamp than the seal does.")
    if bool(f["flags"] & dhsign.FLAG_ANCHOR) == anch and person["ts"] > notary_ts:
        problems.append("The notary's seal is older than the person's: the times are out of order.")
    out["ok"] = not problems
    return out
