"""Checks vectors.json against the Python reference code (python/). Exit 0 when every vector holds.

  python tests/vectors/run_vectors.py
"""
import hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "python"))
import bip340, dhsign, notary  # noqa: E402

V = json.load(open(os.path.join(HERE, "vectors.json"), encoding="utf-8"))
n = 0


def ok(cond, what):
    global n
    if not cond:
        raise SystemExit("FAILED: " + what)
    n += 1


sha = lambda b: hashlib.sha256(b).hexdigest()

for k in V["keys"]:
    pub = bip340.pubkey_gen(bytes.fromhex(k["secret_key"]))
    ok(pub.hex() == k["public_key"] and dhsign.fingerprint(pub).hex() == k["key_id"] and dhsign.bech32("npub", pub) == k["npub"], "key " + k["label"])

C = V["canonical_json"]
ok(C["profile"] == notary.CANONICAL, "profile name")
for c in C["cases"]:
    b = notary.canonical(c["value"])
    ok(b == c["bytes_utf8"].encode() and sha(b) == c["sha256"], "canonical: " + c["name"])
for c in C["rejects"]:
    try:
        notary.canonical(json.loads(c["value_json"]))
        ok(False, "canonical rejects: " + c["name"])
    except ValueError:
        ok(True, "")

S = V["seal"]
doc, bad = S["document_utf8"].encode(), S["tampered_document_utf8"].encode()
ok(sha(doc) == S["document_sha256"], "document hash")
ok(dhsign.check_registration(S["registration"]) and dhsign.reg_tag(S["registration"], "center_hash") == S["artwork_sha256"], "registration")
owner = bytes.fromhex(S["registration"]["pubkey"])
ring = {dhsign.fingerprint(owner).hex(): owner}
for c in S["cases"]:
    b = c["block"]
    at = (lambda h, b=b: bytes.fromhex(b["hash"]) if b and h == b["height"] else None)
    tm = (lambda h, b=b: b["time"] if b and h == b["height"] else None)
    p = bytes.fromhex(c["payload"])
    f = dhsign.parse_payload(p)
    ok(f["version"] == c["version"] and f["flags"] == c["flags"] and f["ts"] == c["time_field"], "payload fields: " + c["name"])
    if c["version"] == 1:
        m = dhsign.signed_message(bytes.fromhex(S["document_sha256"]), c["time_field"], f["fp"],
                                  bytes.fromhex(S["artwork_sha256"]) if c["flags"] & 4 else None, bytes.fromhex(b["hash"]) if b else None)
        ok(m.hex() == c["signed_message"], "signed message: " + c["name"])
    else:
        ok(dhsign.nostr_event_id(c["stamp_event"]).hex() == c["stamp_event_id"], "stamp event id: " + c["name"])
    ok(dhsign.verify_payload(p, doc, ring, [S["registration"]], block_hash_at=at, block_time_at=tm)[0] is c["valid"], "valid: " + c["name"])
    ok(dhsign.verify_payload(p, bad, ring, [S["registration"]], block_hash_at=at, block_time_at=tm)[0] is False, "a changed document fails: " + c["name"])

R = V["registry"]
rr = notary.read_registry(R["event"], R["provider"])
ok(rr is not None and len(rr["notaries"]) == R["expect"]["notaries"] and len(rr["cancelled"]) == R["expect"]["cancelled"], "registry")
ok(notary.read_registry(R["event"], R["not_the_provider"]) is None, "a registry from another key does not count")

D = V["declaration"]
decl = D["bytes_utf8"].encode()
ok(sha(decl) == D["sha256"], "declaration hash")

N = V["notices"]
for name, want in N["read"].items():
    ev = N["events"][name]
    got = "cancellation" if notary.read_cancellation(ev) else "replacement" if notary.read_replacement(ev) else None
    ok(got == want, "read " + name + ": " + str(got))
pick = lambda x: None if x is None else {k: x[k] for k in ("from", "reason", "by", "before")}
for c in N["later"]:
    got = notary.later_notices(c.get("public_key") or owner.hex(), c["doc_sha256"], decl if c["decl"] else None, c["proven_before"],
                               [N["events"][e] for e in c["events"]], rr["cancelled"] if c["registry"] else None)
    ok(pick(got["seal"]) == c["expect"]["seal"] and pick(got["registration"]) == c["expect"]["registration"]
       and [x["document"] for x in got["replaced_by"]] == c["expect"]["replaced_by"], "later: " + c["name"] + ": " + json.dumps(got, default=str))

print(f"vectors (Python): {n} checks passed")
