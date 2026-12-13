// DigiHan registered seals and notarized documents (release 0.8.0). SPEC.md section 15.
//
// A registered seal is an ordinary seal with the notary's ring around it: an ordinary 78-byte payload in which the
// notary's private key signs the person's declaration file (digihan-declaration-v1). checkRegistration checks that
// ring against the declaration, and the declaration against the seal inside the ring.
//
// A notarized document is two stamps, one inside the other: the person stamps the document; the notary stamps a
// certificate PDF that carries the person's stamped PDF, attached unchanged, and the certificate's facts
// (digihan-certificate-v1). checkNotarized opens the certificate and checks the person's level and the facts.
//
// Who is a notary comes only from outside the files: the public registry of notaries (a Nostr event signed by the
// provider's public key, verifyRegistry) or, for the examples, digihan.org's sample list. notaryStatus says which.
// Needs DHV (verify.js). Runs in browsers and in Node.
"use strict";

const DHR = (() => {
  const V = typeof DHV !== "undefined" ? DHV : require("./verify.js");
  const td = new TextDecoder(), te = new TextEncoder();
  const isHex = (s, n) => typeof s === "string" && s.length === n && /^[0-9a-f]+$/.test(s);
  const cat = (...a) => { const o = new Uint8Array(a.reduce((t, x) => t + x.length, 0)); let k = 0; for (const x of a) { o.set(x, k); k += x.length; } return o; };
  const be5 = t => { const o = new Uint8Array(5); let v = t; for (let i = 4; i >= 0; i--) { o[i] = v % 256; v = Math.floor(v / 256); } return o; };
  const json = b => { try { const o = JSON.parse(td.decode(b)); return o && typeof o === "object" && !Array.isArray(o) ? o : null; } catch (e) { return null; } };
  const isDeclaration = b => { const o = b && b[0] === 0x7b ? json(b) : null; return !!o && o.format === "digihan-declaration-v1"; };
  const isCertificate = b => { const o = b && b[0] === 0x7b ? json(b) : null; return !!o && o.format === "digihan-certificate-v1"; };

  // the message the person's private key signs for the notary's challenge (SPEC.md 15.2)
  const challengeMessage = (challenge, personPub, notaryPub, time) => V.taggedHash("DigiHan/challenge", cat(challenge, personPub, notaryPub, be5(time)));

  // ring: the notary's 78 bytes; decl: the declaration file's bytes; seal: {pub (Uint8Array), center (hex or null),
  // ts (its stated time, or null when it is tied to a Bitcoin block)}, the seal inside the ring, as already checked.
  // Returns {ok, problems[], decl, notaryPub, time}.
  async function checkRegistration(ring, decl, seal) {
    const problems = [], out = { ok: false, problems, decl: null, notaryPub: null, time: null };
    const d = decl ? json(decl) : null;
    if (!d || d.format !== "digihan-declaration-v1") { problems.push("The declaration file could not be read as a DigiHan declaration."); return out; }
    out.decl = d;
    const n = d.notary || {};
    if (d.act !== "registration" || !isHex(d.public_key, 64) || !isHex(n.public_key || "", 64) || !Number.isSafeInteger(d.time)) {
      problems.push("The declaration is missing a public key, the notary's public key or the time."); return out;
    }
    const notaryPub = V.unhex(n.public_key); out.notaryPub = notaryPub; out.time = d.time;
    const f = V.parse(ring);
    if (f.fp !== await V.fingerprint(notaryPub)) problems.push("The notary's ring was not signed with the public key the declaration names for the notary.");
    else {
      const r = await V.checkSeal(ring, notaryPub, await V.sha256(decl), [], null);
      if (!r.ok) problems.push("The notary's signature does not match this declaration.");
      if (f.flags !== 0) problems.push("The notary's ring is not a registration ring.");
      if (f.ts !== d.time) problems.push("The ring's time is not the declaration's time.");
    }
    if (d.public_key !== V.hex(seal.pub)) problems.push("The declaration names another public key than this seal's.");
    if (seal.center && d.artwork_sha256 !== seal.center) problems.push("The declaration names other artwork than this seal's.");
    if (Number.isSafeInteger(seal.ts) && seal.ts + 3600 < d.time) problems.push("The seal's stated time is before the notary registered it, so the stated time is wrong.");
    if (!isHex(d.challenge || "", 64) || !isHex(d.challenge_sig || "", 128)
        || !(await V.schnorrVerify(await challengeMessage(V.unhex(d.challenge), V.unhex(d.public_key), notaryPub, d.time), V.unhex(d.public_key), V.unhex(d.challenge_sig))))
      problems.push("The notary's challenge was not signed by the declaration's public key.");
    out.ok = !problems.length;
    return out;
  }

  // The public registry of notaries: a Nostr event (kind 30078, d tag "digihan-notaries") signed by the provider's
  // public key; its content is {"format": "digihan-notaries-v1", "notaries": [...]}. null if it is not that.
  async function verifyRegistry(ev, providerPubHex) {
    if (!ev || !providerPubHex || ev.pubkey !== providerPubHex || ev.kind !== 30078 || V.tag(ev, "d") !== "digihan-notaries" || !(await V.eventValid(ev))) return null;
    const c = json(te.encode(ev.content || ""));
    return c && c.format === "digihan-notaries-v1" && Array.isArray(c.notaries) ? c.notaries : null;
  }
  // Is this public key a notary at this time? notaries: the registry's list (or null); samples: digihan.org's
  // sample list entries ({fp: {pubkey, notary: {...}}}). -> {status: "enrolled" | "sample" | "lapsed" | "unknown", entry}
  async function notaryStatus(pubHex, time, notaries, samples) {
    const day = t => new Date(t * 1000).toISOString().slice(0, 10);
    const inDates = e => (!e.enrolled || day(time) >= String(e.enrolled).slice(0, 10)) && (!e.commission_expires || day(time) <= e.commission_expires);
    const e = (notaries || []).find(x => x && x.public_key === pubHex && x.status !== "suspended");
    if (e) return { status: inDates(e) ? "enrolled" : "lapsed", entry: e };
    const s = samples && samples[await V.fingerprint(V.unhex(pubHex))];
    if (s && s.pubkey === pubHex && s.notary) return { status: inDates(s.notary) ? "sample" : "lapsed", entry: { ...s.notary, public_key: pubHex } };
    return { status: "unknown", entry: null };
  }

  // The certificate PDF a notary stamped (the signed file of the notary's seal), checked inside. pdf: {listAttached,
  // payloads, blockHashAt} for this certificate's PDF parsing (pagecheck.js, with pdf-lib) and, for a person's seal
  // tied to a Bitcoin block, that block's hash and time (as for DHV.checkSeal). notary: {pub, ts, blockTime} of the
  // notary's seal, already checked; blockTime is the time of the Bitcoin block when the seal is tied to one (ts is
  // then that block's height). Returns {ok, problems[], facts, person: {pub, payload, ts, docName, docBytes, reg, stamped},
  // registration} or null if the file is not a notarial certificate. registration (release 0.9.0): null (the person's
  // seal has no notary's ring), {ok: null} (a ring without its declaration), or checkRegistration's answer.
  async function checkNotarized(cert, notary, pdf) {
    let files;
    try { files = await pdf.listAttached(cert); } catch (e) { return null; }
    const fe = files.find(f => f.bytes && isCertificate(f.bytes));
    if (!fe) return null;
    const facts = json(fe.bytes), problems = [], out = { ok: false, problems, facts, person: null, registration: null };
    const nf = facts.notary || {};
    if (nf.public_key !== V.hex(notary.pub)) problems.push("The certificate names another notary than the one whose seal is on it.");
    if (facts.in_person !== true) problems.push("The certificate does not say that the signer appeared in person.");
    const nAnch = notary.blockTime !== null && notary.blockTime !== undefined, at = nAnch ? notary.blockTime : notary.ts;
    if (!Number.isSafeInteger(facts.time) || !Number.isFinite(at) || Math.abs(facts.time - at) > (nAnch ? 10800 : 3600))
      problems.push("The certificate's time is not the time of the notary's seal.");
    // the person's stamped PDF: attached to the certificate, with the hash the certificate gives
    let stamped = null;
    for (const f of files) if (f.bytes && isHex(facts.record_sha256 || "", 64) && V.hex(await V.sha256(f.bytes)) === facts.record_sha256) { stamped = f; break; }
    if (!stamped) { problems.push("The record the certificate names is not attached to it."); return out; }
    const sets = [...new Set(pdf.payloads(stamped.bytes))];
    if (sets.length !== 1 || !isHex(sets[0], 156)) { problems.push("The attached record is not a stamped file with one seal."); return out; }
    const payload = V.unhex(sets[0]), f = V.parse(payload), inner = await pdf.listAttached(stamped.bytes);
    const regs = [];
    for (const a of inner) if (a.bytes && a.bytes[0] === 0x7b) { const ev = json(a.bytes); if (ev && ev.pubkey && ev.sig && await V.eventValid(ev)) regs.push(ev); }
    const pubs = [...new Set(regs.map(e => e.pubkey))];
    let person = null;
    for (const ph of pubs) {
      const pub = V.unhex(ph); if (await V.fingerprint(pub) !== f.fp) continue;
      for (const a of inner) {
        if (!a.bytes) continue;
        const r = await V.checkSeal(payload, pub, await V.sha256(a.bytes), regs, pdf.blockHashAt || null);
        if (r.ok) { person = { pub, payload, ts: f.ts, docName: a.name, docBytes: a.bytes, reg: r.reg, stamped }; break; }
      }
      if (person) break;
    }
    if (!person) { problems.push("The person's seal on the attached record does not check out against the file inside it."); return out; }
    out.person = person;
    const docSha = V.hex(await V.sha256(person.docBytes));
    for (const a of inner) if (a.name === person.docName && a.bytes && V.hex(await V.sha256(a.bytes)) !== docSha) {
      problems.push("The record carries another file named " + a.name + " that is not the signed file."); break; }
    // release 0.9.0: a record stamped with a registered seal carries the notary's ring and, if the person chose, the
    // declaration: checked as for any registered seal (SPEC.md 15.3); a ring without its declaration is not checked
    const rings = [...new Set(pdf.payloads(stamped.bytes, "DigiHanRegistrationRing"))];
    if (rings.length) {
      const d = inner.find(a => a.bytes && isDeclaration(a.bytes));
      if (rings.length !== 1 || !isHex(rings[0], 156)) problems.push("The record holds more than one notary's ring, or one that cannot be read.");
      else if (!d) out.registration = { ok: null, problems: [], decl: null, ring: V.unhex(rings[0]) };
      else {
        out.registration = await checkRegistration(V.unhex(rings[0]), d.bytes, { pub: person.pub, center: person.reg ? V.tag(person.reg, "center_hash") : null, ts: (f.flags & 1) ? null : f.ts });
        if (!out.registration.ok) problems.push("The notary's ring on the person's seal does not match its declaration: " + out.registration.problems.join(" "));
      }
    }
    if (facts.signer_public_key !== V.hex(person.pub)) problems.push("The certificate names another signer than the person whose seal is on the record.");
    if (facts.record_stamped_at !== person.ts) problems.push("The certificate gives another time for the person's stamp than the seal does.");
    if (((f.flags & 1) !== 0) === nAnch && person.ts > notary.ts) problems.push("The notary's seal is older than the person's: the times are out of order.");
    out.ok = !problems.length;
    return out;
  }

  return { isDeclaration, isCertificate, challengeMessage, checkRegistration, verifyRegistry, notaryStatus, checkNotarized };
})();
if (typeof module !== "undefined" && module.exports) module.exports = DHR;
