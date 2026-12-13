"""DigiHan test vectors (release 0.11.0): writes vectors.json next to this file.

Everything here is made from fixed, published TEST private keys and fixed times, and every signature uses an
all-zero aux value (BIP340), so running this again gives the same bytes. Nothing here is anyone's real seal.

  python tests/vectors/make_vectors.py

Checked by run_vectors.py (the Python reference code) and run_vectors.js (the browser reference code); see README.md.
"""
import hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "python"))
import bip340, dhsign, notary  # noqa: E402

AUX = bytes(32)
sha = lambda b: hashlib.sha256(b).digest()


def key(label):
    sk = sha(("DigiHan test vector key: " + label).encode())
    pub = bip340.pubkey_gen(sk)
    return {"label": label, "secret_key": sk.hex(), "public_key": pub.hex(), "key_id": dhsign.fingerprint(pub).hex(),
            "npub": dhsign.bech32("npub", pub)}, sk, pub


def sign_event(ev, sk):
    ev = dict(ev)
    eid = dhsign.nostr_event_id(ev)
    ev["id"] = eid.hex()
    ev["sig"] = bip340.sign(eid, sk, AUX).hex()
    return ev


K = {}
for label in ("owner", "notary", "provider", "other", "lost"):
    K[label] = key(label)
keys = [K[k][0] for k in K]
skA, pubA = K["owner"][1], K["owner"][2]
skN, pubN = K["notary"][1], K["notary"][2]
skP, pubP = K["provider"][1], K["provider"][2]
skO, pubO = K["other"][1], K["other"][2]
pubL = K["lost"][2]

# ---- digihan-canonical-json/1 (SPEC.md 15.1) ----
canon_cases = []
for name, v in [
    ("keys sorted at every level, inside arrays too", {"b": [{"z": 1, "a": 2}], "a": {"y": None, "x": True}}),
    ("UTF-8 not escaped; quote, backslash and control characters escaped", {"name": "印 Ünï \"q\" \\ \n\t\u0001\u001f", "emoji": "😀"}),
    ("integers at the limits", {"max": 2 ** 53 - 1, "min": -(2 ** 53 - 1), "zero": 0}),
    ("a declaration's shape", {"format": "digihan-declaration-v1", "act": "registration", "public_key": pubA.hex(), "id": None,
                               "notary": {"public_key": pubN.hex(), "name": "Test notary"}, "time": 1797000000}),
]:
    b = notary.canonical(v)
    canon_cases.append({"name": name, "value": v, "bytes_utf8": b.decode(), "sha256": sha(b).hex()})
canon_rejects = [
    {"name": "a number with a fraction", "value_json": "{\"a\":1.5}"},
    {"name": "an integer beyond 2^53 - 1", "value_json": "{\"a\":9007199254740992}"},
    {"name": "a key that is not ASCII", "value_json": "{\"\u00e9\":1}"},
    {"name": "a lone surrogate", "value_json": "{\"a\":\"\\ud800\"}"},
]

# ---- the owner's artwork registration (section 7) ----
art = b"DigiHan test vector artwork (not a picture; only its SHA-256 is used)"
ch = sha(art)
reg = sign_event({"pubkey": pubA.hex(), "created_at": 1796990000, "kind": 30078,
                  "tags": [["d", "digihan-center:" + ch.hex()], ["center_hash", ch.hex()], ["f", dhsign.fingerprint(pubA).hex()],
                           ["alt", "DigiHan seal: artwork registration"], ["t", "digihan"]],
                  "content": json.dumps({"app": "DigiHan", "format": "v0.3", "center_hash": ch.hex()})}, skA)

# ---- payloads (sections 4 to 6) ----
doc = b"DigiHan test vector document.\n"
dh = sha(doc)
fpA = dhsign.fingerprint(pubA)
block = {"height": 930000, "hash": sha(b"DigiHan test vector block").hex(), "time": 1796999400}
payload_cases = []


def v1(name, ts, center, anchored):
    p = dhsign.seal_payload(skA, pubA, doc, ts, ch if center else None, AUX,
                            (block["height"], bytes.fromhex(block["hash"])) if anchored else None)
    m = dhsign.signed_message(dh, block["height"] if anchored else ts, fpA, ch if center else None, bytes.fromhex(block["hash"]) if anchored else None)
    payload_cases.append({"name": name, "version": 1, "flags": (4 if center else 0) | (1 if anchored else 0), "time_field": block["height"] if anchored else ts,
                          "block": block if anchored else None, "signed_message": m.hex(), "payload": p.hex(), "valid": True})


def v2(name, ts, anchored):
    F = block["height"] if anchored else ts
    ev = dhsign.stamp_event(pubA, dh, F, fpA, ch, (block["height"], bytes.fromhex(block["hash"]), block["time"]) if anchored else None)
    eid = dhsign.nostr_event_id(ev)
    sig = bip340.sign(eid, skA, AUX)
    p = bytes([(2 << 4) | 4 | (1 if anchored else 0)]) + fpA + F.to_bytes(5, "big") + sig
    payload_cases.append({"name": name, "version": 2, "flags": 4 | (1 if anchored else 0), "time_field": F, "block": block if anchored else None,
                          "stamp_event": ev, "stamp_event_id": eid.hex(), "payload": p.hex(), "valid": True})


v1("version 1, no artwork, time stated", 1797000000, False, False)
v1("version 1, artwork, time stated", 1797000000, True, False)
v1("version 1, artwork, tied to a Bitcoin block", 0, True, True)
v2("version 2 (stamp event), artwork, time stated", 1797000000, False)
v2("version 2 (stamp event), artwork, tied to a Bitcoin block", 0, True)

# ---- the registry of notaries (15.4, 16.3) and a declaration (15.1) ----
decl = notary.canonical({"format": "digihan-declaration-v1", "act": "registration", "public_key": pubA.hex(), "artwork_sha256": ch.hex(),
                         "name": "Test owner", "id": None, "challenge": sha(b"challenge").hex(), "challenge_sig": "00" * 64,
                         "notary": {"name": "Test notary", "public_key": pubN.hex(), "commission": "T-1", "commission_expires": "2030-12-31",
                                    "jurisdiction": "Test county"}, "time": 1796995000})
decl_sha = sha(decl).hex()
T_REG = 1797100000
registry = sign_event({"pubkey": pubP.hex(), "created_at": T_REG, "kind": 30078,
                       "tags": [["d", "digihan-notaries"], ["alt", "DigiHan: the public registry of notaries"], ["t", "digihan"]],
                       "content": json.dumps({"format": "digihan-notaries-v1",
                                              "notaries": [{"public_key": pubN.hex(), "name": "Test notary", "commission": "T-1",
                                                            "commission_expires": "2030-12-31", "jurisdiction": "Test county", "enrolled": "2026-01-01"}],
                                              "cancelled": [{"public_key": pubL.hex(), "from": 1797050000, "reason": "lost"},
                                                            {"public_key": pubA.hex(), "from": 1797080000, "reason": "other", "registration": decl_sha}]},
                                             separators=(",", ":"))}, skP)

# ---- later notices (sections 16 and 17) ----
T1, T2, T3 = 1797200000, 1797300000, 1797400000
doc2 = b"DigiHan test vector document, corrected.\n"
events = {
    "owner_cancels": sign_event(notary.cancellation_event(pubA.hex(), pubA.hex(), T1 - 3600, "stolen", at=T1), skA),
    "notary_cancels_registration": sign_event(notary.cancellation_event(pubN.hex(), pubA.hex(), T2, "retired", decl_sha, at=T2), skN),
    "other_key_cancels": sign_event(notary.cancellation_event(pubO.hex(), pubA.hex(), T1 - 7200, "stolen", at=T1), skO),
    "other_key_cancels_registration": sign_event(notary.cancellation_event(pubO.hex(), pubA.hex(), T2 - 7200, "other", decl_sha, at=T2), skO),
    "owner_replaces": sign_event(notary.replacement_event(pubA.hex(), sha(doc2).hex(), [{"document_sha256": dh.hex(), "name": "document.txt",
                                                          "payload": payload_cases[1]["payload"]}], "a typo corrected", at=T3), skA),
    "other_key_replaces": sign_event(notary.replacement_event(pubO.hex(), sha(b"x").hex(), [{"document_sha256": dh.hex(), "name": "document.txt"}], at=T3), skO),
}
bad = dict(events["owner_cancels"]); bad["tags"] = [t if t[0] != "f" else ["f", dhsign.fingerprint(pubO).hex()] for t in bad["tags"]]
events["owner_cancels_wrong_f_tag"] = sign_event({k: v for k, v in bad.items() if k not in ("id", "sig")}, skA)
tampered = dict(events["owner_cancels"]); tampered["content"] = tampered["content"].replace("stolen", "lost")
events["owner_cancels_tampered"] = tampered
read_expect = {"owner_cancels": "cancellation", "notary_cancels_registration": "cancellation", "other_key_cancels": "cancellation",
               "other_key_cancels_registration": "cancellation", "owner_replaces": "replacement", "other_key_replaces": "replacement",
               "owner_cancels_wrong_f_tag": None, "owner_cancels_tampered": None}

all_events = list(events)
later_cases = [
    {"name": "owner's cancellation, no time proof: cancelled", "events": all_events, "registry": False, "decl": False, "proven_before": None,
     "doc_sha256": dh.hex(),
     "expect": {"seal": {"from": T1 - 3600, "reason": "stolen", "by": "owner", "before": False}, "registration": None,
                "replaced_by": [sha(doc2).hex()]}},
    {"name": "owner's cancellation, a time proof before it: the stamp stands", "events": ["owner_cancels"], "registry": False, "decl": False,
     "proven_before": T1 - 3601, "doc_sha256": dh.hex(),
     "expect": {"seal": {"from": T1 - 3600, "reason": "stolen", "by": "owner", "before": True}, "registration": None, "replaced_by": []}},
    {"name": "a time proof at the cancellation's time is not before it", "events": ["owner_cancels"], "registry": False, "decl": False,
     "proven_before": T1 - 3600, "doc_sha256": dh.hex(),
     "expect": {"seal": {"from": T1 - 3600, "reason": "stolen", "by": "owner", "before": False}, "registration": None, "replaced_by": []}},
    {"name": "cancellations signed by another key, a bad f tag, a changed content: none counts", "decl": True, "registry": False,
     "events": ["other_key_cancels", "other_key_cancels_registration", "owner_cancels_wrong_f_tag", "owner_cancels_tampered", "other_key_replaces"],
     "proven_before": None, "doc_sha256": dh.hex(), "expect": {"seal": None, "registration": None, "replaced_by": []}},
    {"name": "the notary named in the declaration cancels the registration", "events": ["notary_cancels_registration"], "registry": False, "decl": True,
     "proven_before": None, "doc_sha256": dh.hex(),
     "expect": {"seal": None, "registration": {"from": T2, "reason": "retired", "by": "notary", "before": False}, "replaced_by": []}},
    {"name": "a registration's cancellation without the declaration is not applied", "events": ["notary_cancels_registration"], "registry": False,
     "decl": False, "proven_before": None, "doc_sha256": dh.hex(), "expect": {"seal": None, "registration": None, "replaced_by": []}},
    {"name": "the registry's list: the registration (earliest from wins over the notary's)", "events": ["notary_cancels_registration"], "registry": True,
     "decl": True, "proven_before": None, "doc_sha256": dh.hex(),
     "expect": {"seal": None, "registration": {"from": 1797080000, "reason": "other", "by": "registry", "before": False}, "replaced_by": []}},
    {"name": "the registry's list: a seal whose private key was lost", "events": [], "registry": True, "decl": False, "proven_before": None,
     "doc_sha256": dh.hex(), "public_key": pubL.hex(),
     "expect": {"seal": {"from": 1797050000, "reason": "lost", "by": "registry", "before": False}, "registration": None, "replaced_by": []}},
    {"name": "the new stamp is not replaced by its own notice", "events": ["owner_replaces"], "registry": False, "decl": False, "proven_before": None,
     "doc_sha256": sha(doc2).hex(), "expect": {"seal": None, "registration": None, "replaced_by": []}},
]

out = {
    "about": "DigiHan test vectors, release 0.11.0. TEST KEYS ONLY: the secret keys below are published and must never hold anything. "
             "Signatures use BIP340 with an all-zero aux value. Made by make_vectors.py; checked by run_vectors.py and run_vectors.js.",
    "keys": keys,
    "canonical_json": {"profile": notary.CANONICAL, "cases": canon_cases, "rejects": canon_rejects},
    "seal": {"document_utf8": doc.decode(), "document_sha256": dh.hex(), "artwork_sha256": ch.hex(), "registration": reg,
             "tampered_document_utf8": doc.decode() + "!", "cases": payload_cases},
    "registry": {"event": registry, "provider": pubP.hex(), "expect": {"notaries": 1, "cancelled": 2},
                 "not_the_provider": pubO.hex()},
    "declaration": {"bytes_utf8": decl.decode(), "sha256": decl_sha},
    "notices": {"events": events, "read": read_expect, "later": later_cases},
}
open(os.path.join(HERE, "vectors.json"), "w").write(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
print("wrote vectors.json:", len(canon_cases), "canonical,", len(payload_cases), "payloads,", len(events), "notices,", len(later_cases), "later cases")
