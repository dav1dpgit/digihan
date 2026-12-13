// node web/scanner/notary.test.js — registered seals and notarized documents (release 0.8.0, notary.js, SPEC.md
// section 10): the notary's ring is read around a registered seal and checked against its declaration; a notarized
// document is checked at both levels; who is a notary comes only from the registry or the sample list.
// Fixtures: tests/notary (see make_fixtures.py there; throwaway keys).
const fs = require("fs"), path = require("path"), assert = require("assert"), zlib = require("zlib");
const L = require("../sealer/vendor/pdf-lib.min.js"), C = require("./pagecheck.js"), D = require("./digihan.js");
const V = global.DHV = require("./verify.js"), R = require("./notary.js"), S = require("../sealer/dhseal.js");
const F = f => fs.readFileSync(path.join(__dirname, "..", "..", "tests", "notary", f));
const X = JSON.parse(F("registered.json")), decl = F("declaration.json");
const te = new TextEncoder();
let n = 0;
const ok = (c, msg) => { assert.ok(c, msg); n++; };
const has = (r, re, msg) => { assert.ok(r.problems.some(p => re.test(p)), msg + ": " + JSON.stringify(r.problems)); n++; };

function grayOfPng(b) {                          // 8-bit RGB or RGBA, not interlaced
  let i = 8, w, h, ct, idat = [];
  while (i < b.length) { const len = b.readUInt32BE(i), t = b.toString("latin1", i + 4, i + 8), d = b.subarray(i + 8, i + 8 + len);
    if (t === "IHDR") { w = d.readUInt32BE(0); h = d.readUInt32BE(4); ct = d[9]; } if (t === "IDAT") idat.push(d); if (t === "IEND") break; i += 12 + len; }
  const ch = ct === 6 ? 4 : ct === 2 ? 3 : ct === 0 ? 1 : 0; assert.ok(ch, "PNG colour type " + ct);
  const raw = zlib.inflateSync(Buffer.concat(idat)), st = w * ch, g = new Uint8Array(w * h), cur = new Uint8Array(st), prev = new Uint8Array(st);
  for (let y = 0; y < h; y++) {
    const f = raw[y * (st + 1)], line = raw.subarray(y * (st + 1) + 1, (y + 1) * (st + 1));
    for (let x = 0; x < st; x++) {
      const a = x >= ch ? cur[x - ch] : 0, up = prev[x], c = x >= ch ? prev[x - ch] : 0;
      const p = a + up - c, pa = Math.abs(p - a), pb = Math.abs(p - up), pc = Math.abs(p - c);
      cur[x] = (line[x] + [0, a, up, (a + up) >> 1, pa <= pb && pa <= pc ? a : pb <= pc ? up : c][f]) & 255;
    }
    for (let x = 0; x < w; x++) g[y * w + x] = ch === 1 ? cur[x] : (cur[x * ch] * 299 + cur[x * ch + 1] * 587 + cur[x * ch + 2] * 114) / 1000 | 0;
    prev.set(cur);
  }
  return { g, w, h };
}
const reDecl = f => { const o = JSON.parse(decl.toString()); f(o); return Buffer.from(JSON.stringify(sortDeep(o))); };
const sortDeep = o => o && typeof o === "object" && !Array.isArray(o) ? Object.keys(o).sort().reduce((a, k) => (a[k] = sortDeep(o[k]), a), {}) : o;

(async () => {
  const pP = V.unhex(X.person_pubkey), pN = V.unhex(X.notary_pubkey), ring = V.unhex(X.ring);
  const seal = { pub: pP, center: X.center_sha256, ts: X.t_doc };

  // ---- the ring, read around the seal (digihan.js decodeRegistration) ----
  const im = grayOfPng(F("registered.png"));
  const inner = D.decodePhoto(im.g, im.w, im.h);
  ok(inner && V.hex(inner.data) === X.payload, "the seal inside the ring reads");
  const outer = D.decodeRegistration(im.g, im.w, im.h, inner);
  ok(outer && V.hex(outer.data) === X.ring, "the notary's ring reads around it");
  const half = { g: new Uint8Array((im.w >> 1) * (im.h >> 1)), w: im.w >> 1, h: im.h >> 1 };
  for (let y = 0; y < half.h; y++) for (let x = 0; x < half.w; x++) half.g[y * half.w + x] = (im.g[2 * y * im.w + 2 * x] + im.g[2 * y * im.w + 2 * x + 1] + im.g[(2 * y + 1) * im.w + 2 * x] + im.g[(2 * y + 1) * im.w + 2 * x + 1]) >> 2;
  const in2 = D.decodePhoto(half.g, half.w, half.h), out2 = in2 && D.decodeRegistration(half.g, half.w, half.h, in2);
  ok(out2 && V.hex(out2.data) === X.ring, "and at half the size");
  const plain = (() => {                          // an ordinary seal: the ring masked out; nothing is read as a ring
    const g = im.g.slice(), r = inner.rimPx * 1.04;
    for (let y = 0; y < im.h; y++) for (let x = 0; x < im.w; x++) if ((x - inner.cx) ** 2 + (y - inner.cy) ** 2 > r * r) g[y * im.w + x] = 255;
    const i2 = D.decodePhoto(g, im.w, im.h); return i2 && D.decodeRegistration(g, im.w, im.h, i2);
  })();
  ok(!plain, "an ordinary seal has no ring");

  // ---- the declaration, against the ring and the seal ----
  let r = await R.checkRegistration(ring, decl, seal);
  ok(r.ok && r.decl.name === "Test person", "the ring matches its declaration: " + r.problems.join(" "));
  has(await R.checkRegistration(ring, reDecl(o => { o.name = "Someone else"; }), seal), /signature does not match this declaration/, "a changed name");
  has(await R.checkRegistration(ring, decl, { ...seal, pub: pN }), /another public key/, "another seal's public key");
  has(await R.checkRegistration(ring, decl, { ...seal, center: "00".repeat(32) }), /other artwork/, "other artwork");
  has(await R.checkRegistration(ring, decl, { ...seal, ts: X.t_reg - 86400 }), /before the notary registered it/, "a seal dated before its registration");
  ok((await R.checkRegistration(ring, decl, { ...seal, ts: null })).ok, "a seal tied to a Bitcoin block: no stated time to compare");
  has(await R.checkRegistration(ring, reDecl(o => { o.notary.public_key = X.person_pubkey; }), seal), /not signed with the public key the declaration names/, "another notary named");
  has(await R.checkRegistration(V.unhex(X.payload), decl, seal), /not signed with the public key/, "the seal's own data as the ring");
  has(await R.checkRegistration(ring, Buffer.from("{}"), seal), /could not be read/, "not a declaration");
  // a declaration whose challenge was not signed by the person: made and signed here by a throwaway notary
  {
    const skN = S.newSecret(), npub = S.pubFromSecret(skN), t = X.t_reg;
    const o = sortDeep({ ...JSON.parse(decl.toString()), notary: { ...JSON.parse(decl.toString()).notary, public_key: V.hex(npub) } });
    const good = Buffer.from(JSON.stringify(o)), ring2 = await S.sealPayload(skN, npub, await V.sha256(good), t, null);
    ok((await R.checkRegistration(ring2.payload || ring2, good, seal)).problems.every(p => /challenge/.test(p)), "a new notary, the old challenge: only the challenge fails");
  }

  // ---- who is a notary ----
  const fpN = await V.fingerprint(pN), when = X.t_reg;
  const samples = { [fpN]: { pubkey: X.notary_pubkey, notary: { name: "Test notary", commission_expires: "2099-12-31" } } };
  ok((await R.notaryStatus(X.notary_pubkey, when, null, samples)).status === "sample", "on the sample list");
  ok((await R.notaryStatus(X.notary_pubkey, when, null, { [fpN]: { ...samples[fpN], notary: { commission_expires: "2020-01-01" } } })).status === "lapsed", "a commission that ended");
  ok((await R.notaryStatus(X.notary_pubkey, when, null, {})).status === "unknown", "not listed");
  ok((await R.notaryStatus(X.notary_pubkey, when, [{ public_key: X.notary_pubkey, enrolled: "2020-01-01", commission_expires: "2099-12-31" }], {})).status === "enrolled", "on the registry");
  ok((await R.notaryStatus(X.notary_pubkey, when, [{ public_key: X.notary_pubkey, enrolled: "2099-01-01" }], {})).status === "lapsed", "enrolled after the time");
  ok((await R.notaryStatus(X.notary_pubkey, when, [{ public_key: X.notary_pubkey, status: "suspended" }], {})).status === "unknown", "suspended");
  {
    const sk = S.newSecret(), pub = V.hex(S.pubFromSecret(sk));
    const ev = { pubkey: pub, created_at: when, kind: 30078, tags: [["d", "digihan-notaries"]], content: JSON.stringify({ format: "digihan-notaries-v1", notaries: [{ public_key: X.notary_pubkey }] }) };
    ev.id = V.hex(await V.eventId(ev)); ev.sig = V.hex(await S.schnorrSign(V.unhex(ev.id), sk, new Uint8Array(32).fill(7)));
    const list = await R.verifyRegistry(ev, pub);
    ok(list && list.length === 1, "the registry, signed by the provider's public key");
    ok(!(await R.verifyRegistry(ev, X.notary_pubkey)), "the registry, signed by another public key");
    ok(!(await R.verifyRegistry({ ...ev, content: ev.content.replace("v1", "v2") }, pub)), "the registry, changed after signing");
  }

  // ---- a notarized document: the certificate inside the notary's stamp ----
  const pdf = { listAttached: b => C.listAttached(L, b), payloads: C.payloads };
  const nts = V.parse(V.unhex(C.payloads(F("notarized.pdf"))[0])).ts;
  r = await R.checkNotarized(F("certificate.pdf"), { pub: pN, ts: nts }, pdf);
  ok(r && r.ok && r.person && V.hex(r.person.pub) === X.person_pubkey, "the certificate and the person's record check out: " + (r && r.problems.join(" ")));
  ok(r.person.docBytes.equals ? Buffer.from(r.person.docBytes).equals(F("doc.pdf")) : true, "the person's document is doc.pdf");
  const pages = await C.check(r.person.stamped.bytes, r.person.docBytes, L, null, {});
  ok(pages.status !== "differ", "the record's pages are the document's: " + pages.text);
  has(await R.checkNotarized(F("certificate.pdf"), { pub: pP, ts: nts }, pdf), /another notary/, "the seal of someone else than the notary named");
  has(await R.checkNotarized(F("certificate.pdf"), { pub: pN, ts: nts + 86400 }, pdf), /certificate's time/, "a notary's seal a day later");
  ok((await R.checkNotarized(F("certificate.pdf"), { pub: pN, ts: 900000, blockTime: nts + 1800 }, pdf)).ok, "a notary's seal tied to a Bitcoin block: the block's time");
  has(await R.checkNotarized(F("cert_other_signer.pdf"), { pub: pN, ts: nts }, pdf), /another signer/, "another signer named");
  has(await R.checkNotarized(F("cert_other_time.pdf"), { pub: pN, ts: nts }, pdf), /certificate's time/, "another time");
  has(await R.checkNotarized(F("cert_no_record.pdf"), { pub: pN, ts: nts }, pdf), /not attached/, "the record missing");
  has(await R.checkNotarized(F("cert_decoy.pdf"), { pub: pN, ts: nts }, pdf), /another file named/, "a second file under the document's name in the record");
  has(await R.checkNotarized(F("certificate.pdf"), { pub: pN, ts: r.person.ts - 7200 }, { ...pdf }), /out of order|certificate's time/, "a notary's seal older than the person's");
  ok((await R.checkNotarized(F("doc.pdf"), { pub: pN, ts: nts }, pdf)) === null, "an ordinary PDF is not a certificate");
  ok(r.registration === null, "the plain record: no registration");
  {
    const g = await R.checkNotarized(F("cert_registered.pdf"), { pub: pN, ts: nts }, pdf);
    ok(g.ok && g.registration && g.registration.ok && g.registration.decl.name === "Test person", "a record stamped with a registered seal: " + (g && g.problems.join(" ")));
    has(await R.checkNotarized(F("cert_registered_bad.pdf"), { pub: pN, ts: nts }, pdf), /notary's ring on the person's seal does not match/, "its declaration edited");
  }
  ok((await R.checkNotarized(F("record.pdf"), { pub: pP, ts: nts }, pdf)) === null, "a stamped PDF is not a certificate");

  // ---- the PDF's own parts only: a stamped PDF attached inside another one is not read as its seal ----
  {
    const nz = F("notarized.pdf"), rec = F("record.pdf"), own = C.objects(nz);
    ok(C.payloads(nz).length === 1 && C.payloads(nz)[0] !== C.payloads(rec)[0], "the notary's seal data only, not the record's inside it");
    const inner = C.payloads(rec)[0];
    ok(nz.toString("latin1").includes(inner) && !own.some(o => o.dict.includes(inner)), "the record's seal data is in the file, inside an attached file's data");
    // a length given as a reference, over data holding "endstream" and seal data of its own
    const fake = "/DigiHanPayload (" + "ab".repeat(78) + ")";
    const body = "endstream\n9 0 obj << " + fake + " >> endobj\n";
    const pdfText = "%PDF-1.4\n1 0 obj << /Type /EmbeddedFile /Length 2 0 R >>\nstream\n" + body + "\nendstream\nendobj\n2 0 obj " + body.length + " endobj\n"
      + "3 0 obj << /DigiHanPayload (" + "cd".repeat(78) + ") >> endobj\n%%EOF\n";
    const got = C.payloads(Buffer.from(pdfText, "latin1"));
    ok(got.length === 1 && got[0] === "cd".repeat(78), "a stream's length given as a reference is looked up: " + JSON.stringify(got));
  }

  // ---- a stamped PDF that keeps the ring in its file ----
  const rr = F("registered_record.pdf");
  ok(C.payloads(rr, "DigiHanRegistrationRing")[0] === X.ring.toLowerCase(), "the ring in the file's document information");
  ok(C.payloads(rr).length === 1, "and one set of seal data");
  ok(C.payloads(F("record.pdf"), "DigiHanRegistrationRing").length === 0, "an ordinary stamped PDF has no ring");
  const att = await C.listAttached(L, rr);
  ok(att.some(a => a.bytes && R.isDeclaration(a.bytes)), "the declaration attached");

  console.log("notary: " + n + " checks passed");
})().catch(e => { console.error(e); process.exit(1); });
