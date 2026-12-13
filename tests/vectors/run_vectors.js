// node tests/vectors/run_vectors.js — checks vectors.json against the browser reference code (web/). Exit 0 when
// every vector holds.
const fs = require("fs"), path = require("path");
const V = global.DHV = require("../../web/scanner/verify.js"), S = require("../../web/sealer/dhseal.js"), R = require("../../web/scanner/notary.js");
const X = JSON.parse(fs.readFileSync(path.join(__dirname, "vectors.json"), "utf8"));
const te = new TextEncoder(), td = new TextDecoder();
let n = 0;
const ok = (c, what) => { if (!c) { console.error("FAILED: " + what); process.exit(1); } n++; };
const hx = async b => V.hex(await V.sha256(b));

(async () => {
  for (const k of X.keys) {
    const pub = S.pubFromSecret(V.unhex(k.secret_key));
    ok(V.hex(pub) === k.public_key && await V.fingerprint(pub) === k.key_id && V.npubEncode(pub) === k.npub, "key " + k.label);
  }
  const C = X.canonical_json;
  ok(C.profile === S.CANONICAL, "profile name");
  for (const c of C.cases) { const b = S.canonical(c.value); ok(td.decode(b) === c.bytes_utf8 && await hx(b) === c.sha256, "canonical: " + c.name); }
  for (const c of C.rejects) {
    let threw = false;
    try { S.canonical(JSON.parse(c.value_json)); } catch (e) { threw = true; }
    ok(threw, "canonical rejects: " + c.name);
  }

  const Sd = X.seal, doc = te.encode(Sd.document_utf8), bad = te.encode(Sd.tampered_document_utf8);
  ok(await hx(doc) === Sd.document_sha256, "document hash");
  ok(await V.eventValid(Sd.registration) && V.tag(Sd.registration, "center_hash") === Sd.artwork_sha256, "registration");
  const owner = V.unhex(Sd.registration.pubkey);
  for (const c of Sd.cases) {
    const b = c.block, at = async h => b && h === b.height ? { hash: V.unhex(b.hash), time: b.time } : null;
    const p = V.unhex(c.payload), f = V.parse(p);
    ok(f.version === c.version && f.flags === c.flags && f.ts === c.time_field, "payload fields: " + c.name);
    if (c.version === 1) {
      const m = await V.signedMessage(V.unhex(Sd.document_sha256), p.slice(9, 14), p.slice(1, 9), c.flags & 4 ? V.unhex(Sd.artwork_sha256) : null, b ? V.unhex(b.hash) : null);
      ok(V.hex(m) === c.signed_message, "signed message: " + c.name);
    } else ok(V.hex(await V.eventId(c.stamp_event)) === c.stamp_event_id, "stamp event id: " + c.name);
    ok((await V.checkSeal(p, owner, await V.sha256(doc), [Sd.registration], at)).ok === c.valid, "valid: " + c.name);
    ok((await V.checkSeal(p, owner, await V.sha256(bad), [Sd.registration], at)).ok === false, "a changed document fails: " + c.name);
  }

  const Rg = X.registry, rr = await R.readRegistry(Rg.event, Rg.provider);
  ok(rr && rr.notaries.length === Rg.expect.notaries && rr.cancelled.length === Rg.expect.cancelled, "registry");
  ok((await R.readRegistry(Rg.event, Rg.not_the_provider)) === null, "a registry from another key does not count");

  const decl = te.encode(X.declaration.bytes_utf8);
  ok(await hx(decl) === X.declaration.sha256, "declaration hash");

  const N = X.notices;
  for (const [name, want] of Object.entries(N.read)) {
    const ev = N.events[name], got = (await R.readCancellation(ev)) ? "cancellation" : (await R.readReplacement(ev)) ? "replacement" : null;
    ok(got === want, "read " + name + ": " + got);
  }
  // the browser code builds the same events, byte for byte, as the Python code that made these
  for (const name of ["owner_cancels", "notary_cancels_registration"]) {
    const ev = N.events[name], c = JSON.parse(ev.content);
    const t = await R.cancellationEvent(ev.pubkey, { public_key: c.public_key, from: c.from, reason: c.reason, registration: c.registration }, ev.created_at);
    ok(V.hex(await V.eventId(t)) === ev.id, "the same event built here: " + name);
  }
  {
    const ev = N.events.owner_replaces, c = JSON.parse(ev.content);
    const t = await R.replacementEvent(ev.pubkey, { document_sha256: c.document_sha256, replaces: c.replaces, reason: c.reason }, ev.created_at);
    ok(V.hex(await V.eventId(t)) === ev.id, "the same event built here: owner_replaces");
  }
  const pick = x => x === null ? null : { from: x.from, reason: x.reason, by: x.by, before: x.before };
  for (const c of N.later) {
    const got = await R.laterNotices({ pub: c.public_key || V.hex(owner), docSha: c.doc_sha256, decl: c.decl ? decl : null, provenBefore: c.proven_before,
                                       events: c.events.map(e => N.events[e]), registryCancelled: c.registry ? rr.cancelled : null });
    ok(JSON.stringify(pick(got.seal)) === JSON.stringify(c.expect.seal) && JSON.stringify(pick(got.registration)) === JSON.stringify(c.expect.registration)
       && JSON.stringify(got.replacedBy.map(x => x.document)) === JSON.stringify(c.expect.replaced_by), "later: " + c.name + ": " + JSON.stringify(got, (k, v) => k === "ev" ? undefined : v));
  }
  console.log("vectors (JavaScript): " + n + " checks passed");
})().catch(e => { console.error(e); process.exit(1); });
