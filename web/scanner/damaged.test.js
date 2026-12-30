// A ring with a part missing (release 0.13.0): the scanner's second reading (digihan.js decodeDamaged,
// decodeRegistrationDamaged) and the error correction told which bytes are missing (rsDecodeMissing).
// Run: node web/scanner/damaged.test.js      A much larger set, under camera conditions: tests/make_damaged.py
global.DHV = require("./verify.js");
const fs = require("fs"), path = require("path"), zlib = require("zlib"), D = require("./digihan.js"), S = require("../sealer/dhseal.js"), V = global.DHV;
let n = 0;
const ok = (c, what) => { if (!c) { console.error("FAILED:", what); process.exit(1); } n++; };
let seed = 20261228;
const rnd = () => (seed = (seed * 48271) % 2147483647) / 2147483647, bytes = k => Uint8Array.from({ length: k }, () => (rnd() * 256) | 0);
const sealData = () => { const p = bytes(78); p[0] = 0x24; return p; };
const some = (k, of) => { const a = Array.from({ length: of }, (_, i) => i); for (let i = 0; i < k; i++) { const j = i + ((rnd() * (of - i)) | 0); [a[i], a[j]] = [a[j], a[i]]; } return a.slice(0, k); };

// ---- the error correction ----
{
  const spare = 45 - 8;                    // 8 of the 45 spare bytes are never used up
  let right = 0, past = 0, junk = 0; const runs = 1500;
  for (let i = 0; i < runs; i++) {
    const p = sealData(), cw = Uint8Array.from(S.rsEncode(p, 45)), lost = i % (spare + 1), wrong = (spare - lost) >> 1, at = some(lost + wrong + 3, 123), x = cw.slice();
    for (const q of at.slice(0, lost)) x[q] = (rnd() * 256) | 0;
    for (const q of at.slice(lost, lost + wrong)) x[q] ^= 1 + ((rnd() * 255) | 0);
    const r = D.rsDecodeMissing(x, at.slice(0, lost)); if (r && V.hex(r.data) === V.hex(p)) right++;
    for (const q of at.slice(lost + wrong)) x[q] ^= 1 + ((rnd() * 255) | 0);
    if (D.rsDecodeMissing(x, at.slice(0, lost))) past++;
    if (D.rsDecodeMissing(bytes(123), at.slice(0, lost))) junk++;
  }
  ok(right === runs, "37 missing bytes, or fewer with half the rest wrong, are repaired: " + right + " of " + runs);
  ok(past === 0, "three wrong bytes more are refused, not guessed"); ok(junk === 0, "data that is not a seal is refused");
  ok(!D.rsDecodeMissing(S.rsEncode(sealData(), 45), some(38, 123)), "38 missing bytes are refused, though what is left is right");
}

// ---- seals drawn here: ink 91, paper 255, `px` pixels per mm, seen from a slight angle ----
function draw(stream, px, o = {}) {
  const R = 22.5, side = Math.round(2 * R * px * 1.35), g = new Uint8Array(side * side).fill(255), G = D.PROFILES[0], c = side / 2, k = 1 / 1.04;
  const cells = []; { let i = 0; for (const C of G.cells) { cells.push(stream.slice(i, i + C)); i += C; } }
  const at = (x, y) => {                   // is this point of the seal, in mm, ink?
    const r = Math.hypot(x, y); let a = Math.atan2(x, -y); if (a < 0) a += 2 * Math.PI;           // clockwise from 12 o'clock
    if (r > R || (o.gap && Math.abs(((a * 180 / Math.PI - o.gap[0] + 540) % 360) - 180) <= 180 * o.gap[1] && r > 14.9)) return o.gap && o.gap[2] && r < R + 1 && r > 14.9 && Math.abs(((a * 180 / Math.PI - o.gap[0] + 540) % 360) - 180) <= 180 * o.gap[1];
    if (r > G.rRimIn || (r < G.rLocOut && r > G.rLocator)) return true;
    if (r <= G.rBandOut && r >= G.rBandIn) {
      const t = Math.min(4, ((r - G.rBandIn) / G.trackH) | 0), C = G.cells[t], i = ((a * C / (2 * Math.PI)) | 0) % C;
      if (!cells[t][i]) return false;
      const d = 2 * Math.PI * (i + 0.43) / C; return Math.hypot(x - G.trackR[t] * Math.sin(d), y + G.trackR[t] * Math.cos(d)) <= 0.254;
    }
    if (r <= G.rLocator && r >= G.rCenter) for (let j = 0; j < 8; j++) {
      const s = Math.sin(j * Math.PI / 4), q = Math.cos(j * Math.PI / 4), along = x * s - y * q, across = x * q + y * s;
      if (along > 0 && Math.abs(across) <= (j ? 0.4 : 0.8)) return true;
    }
    if (o.inside && r < 14.5) { const f = 22.5 / 14; return o.inside(x * f, y * f); }
    return false;
  };
  const T = (o.turn || 0) * Math.PI / 180;
  if (o.shape) return at;
  for (let y = 0; y < side; y++) for (let x = 0; x < side; x++) {
    let m = 0;
    for (const [i, j] of [[.25, .25], [.75, .25], [.25, .75], [.75, .75]]) { const u = (x + i - c) / px * k, v = (y + j - c) / px / k; if (at(u * Math.cos(T) + v * Math.sin(T), v * Math.cos(T) - u * Math.sin(T))) m++; }
    g[y * side + x] = 255 - 41 * m;
  }
  return { g, w: side, h: side };
}
const same = (r, p) => !!r && V.hex(r.data) === V.hex(p);
{
  let whole = 0, blank = 0, inked = 0, more = 0, first = 0;
  for (let i = 0; i < 16; i++) {
    const p = sealData(), s = S.buildStream(p), px = [8, 9.5, 11, 13][i % 4], turn = 37 * i, mid = 22.5 * i;
    if (i % 4 === 0) { const w = draw(s, px, { turn }); if (same(D.decodeDamaged(w.g, w.w, w.h), p) && same(D.decodeGray(w.g, w.w, w.h), p)) whole++; }
    const b = draw(s, px, { turn, gap: [mid, 1 / 8] }); if (same(D.decodeDamaged(b.g, b.w, b.h), p)) blank++;
    const k = draw(s, px, { turn, gap: [mid, 1 / 8, true] }); if (same(D.decodeDamaged(k.g, k.w, k.h), p)) inked++;
    const m = draw(s, px, { turn, gap: [mid, 3 / 16] }); if (same(D.decodeDamaged(m.g, m.w, m.h), p)) more++; if (D.decodeGray(m.g, m.w, m.h)) first++;
  }
  ok(whole === 4, "a whole seal reads in both readings, the same"); ok(blank === 16, "1/8 of the ring blank, at 16 places: " + blank);
  ok(inked === 16, "1/8 of the ring inked over: " + inked); ok(more >= 15, "3/16 of the ring blank: " + more); ok(first === 0, "which the first reading does not read");
}
{ // never a false reading: half a ring, a ring whose dots are not a seal's data, and pictures with no ring
  let any = 0;
  for (let i = 0; i < 6; i++) { const h = draw(S.buildStream(sealData()), 9, { turn: 50 * i, gap: [60 * i, 0.5] }); if (D.decodeDamaged(h.g, h.w, h.h)) any++; }
  ok(!any, "half of the ring missing: nothing is read");
  for (let i = 0; i < 6; i++) { const h = draw(Uint8Array.from(bytes(1012), b => b & 1), 9, { turn: 50 * i }); if (D.decodeDamaged(h.g, h.w, h.h)) any++; }
  ok(!any, "dots that are not a seal's data: nothing is read");
  const flat = new Uint8Array(500 * 500).fill(240), noise = bytes(500 * 500); ok(!D.decodeDamaged(flat, 500, 500) && !D.decodeDamaged(noise, 500, 500), "blank paper and noise: nothing is read");
}
{ // a seal whose artwork is a picture of another seal: when the outer ring cannot be read, the inner one is not the answer
  const p = sealData(), q = sealData(), inside = draw(S.buildStream(q), 1, { shape: true });
  const w = draw(S.buildStream(p), 15, { inside }); ok(same(D.decodeDamaged(w.g, w.w, w.h), p), "a seal in a seal: the outer one");
  const d = draw(S.buildStream(p), 15, { inside, gap: [100, 1 / 8] }); ok(same(D.decodeDamaged(d.g, d.w, d.h), p), "with 1/8 of the outer ring missing: still the outer one");
  const bad = S.buildStream(p); for (let i = 60; i < 1012; i += 5) bad[i] ^= 1;
  const u = draw(bad, 15, { inside }); ok(!D.decodeDamaged(u.g, u.w, u.h), "an outer ring that cannot be read: nothing, not the inner seal");
}

{ // release 0.13.5: a seal printed in black, with red pen over half of its ring: dark in grey and by the ink's colour, gone in red
  const colour = (r, gb, w, h) => { const c = new Uint8Array(4 * w * h).fill(255); for (let i = 0; i < w * h; i++) { c[4 * i] = r[i]; c[4 * i + 1] = c[4 * i + 2] = gb[i]; } return c; };
  let grey = 0, red = 0, still = 0; const runs = 8;
  for (let i = 0; i < runs; i++) {
    const p = sealData(), px = 6 + i / 4, w = draw(S.buildStream(p), px, { turn: 47 * i }), gb = w.g.slice();
    for (let y = 0; y < w.h; y++) for (let x = 0; x < w.w / 2; x++) if (Math.hypot(x - w.w / 2, y - w.h / 2) < 24 * px) gb[y * w.w + x] = 30;
    const c = colour(w.g, gb, w.w, w.h), g = new Uint8Array(w.g.length); for (let j = 0; j < g.length; j++) g[j] = (c[4 * j] * 299 + c[4 * j + 1] * 587 + c[4 * j + 2] * 114) / 1000;
    if (D.decodeGray(g, w.w, w.h) || D.decodeDamaged(g, w.w, w.h) || D.decodeDamaged(D.inkGray(c, w.w, w.h), w.w, w.h)) grey++;
    if (same(D.decodeDamaged(D.redGray(c, w.w, w.h), w.w, w.h), p)) red++;
    if (same(D.decodeStill(c, w.w, w.h), p)) still++;
  }
  ok(grey === 0, "red pen over half the ring: not read in grey or by the ink's colour (" + grey + ")"); ok(red === runs, "read in red: " + red + " of " + runs); ok(still === runs, "and by the photo path: " + still + " of " + runs);
  const p = sealData(), w = draw(S.buildStream(p), 9), c = colour(w.g, w.g, w.w, w.h); ok(same(D.decodeStill(c, w.w, w.h), p), "an ordinary seal, by the photo path");
  ok(same(D.decodeStill(c.map((v, j) => j % 4 === 3 ? 255 : 255 - v), w.w, w.h), p), "and light on dark");
  ok(!D.decodeStill(bytes(4 * 300 * 300), 300, 300), "coloured noise: nothing is read");
}

{ // release 0.13.6: small rough prints, seen a little unevenly, whose clearest coarse place is a wrong one: each of these
  // was not read before the second reading followed three places (found by a random search: 129 more of 2,727 were read)
  const rough = ({ g, w: W }, by, s1, h1, s2, h2) => {
    const o = new Uint8Array(g.length), c = W / 2;
    for (let y = 0; y < W; y++) for (let x = 0; x < W; x++) {
      const r = Math.hypot(x - c, y - c), a = Math.atan2(y - c, x - c), t = a + (s1 * Math.sin(a + h1) + s2 * Math.sin(2 * a + h2)) / 57.3;
      const u = Math.max(0, Math.min(W - 2, (c + r * Math.cos(t)) | 0)), v = Math.max(0, Math.min(W - 2, (c + r * Math.sin(t)) | 0));
      o[y * W + x] = (g[v * W + u] + g[v * W + u + 1] + g[(v + 1) * W + u] + g[(v + 1) * W + u + 1]) / 4;
    }
    return { g: o.map(z => Math.max(0, Math.min(255, z + by * (rnd() + rnd() - 1)))), w: W, h: W };
  };
  const seeds = [1351242377, 843101698, 1104117573, 833767335, 779897275, 15006676, 1147673078, 188259849], kept = seed; let read = 0;
  for (const at of seeds) {
    seed = at; const p = sealData(), px = 4.6 + rnd() * 1.2, by = 60 + rnd() * 60, s1 = rnd() * 1.6, h1 = rnd() * 6.28, s2 = rnd(), h2 = rnd() * 6.28, turn = (rnd() * 360) | 0;
    const w = rough(draw(S.buildStream(p), px, { turn }), by, s1, h1, s2, h2); if (same(D.decodeDamaged(w.g, w.w, w.h), p)) read++;
  }
  seed = kept; ok(read === seeds.length, "small rough prints: " + read + " of " + seeds.length);
}

// ---- a registered seal: the same part missing from both rings ----
function grayOfPng(b) {                    // 8-bit, not interlaced, as tests/notary/make_fixtures.py writes it
  let p = 8, w, h, ch; const z = [];
  while (p < b.length) { const L = b.readUInt32BE(p), t = b.toString("latin1", p + 4, p + 8), d = b.subarray(p + 8, p + 8 + L); if (t === "IHDR") { w = d.readUInt32BE(0); h = d.readUInt32BE(4); ch = { 0: 1, 2: 3, 6: 4 }[d[9]]; } if (t === "IDAT") z.push(d); p += 12 + L; }
  const raw = zlib.inflateSync(Buffer.concat(z)), g = new Uint8Array(w * h), prev = Buffer.alloc(w * ch), cur = Buffer.alloc(w * ch);
  for (let y = 0; y < h; y++) {
    const o = y * (w * ch + 1), f = raw[o];
    for (let x = 0; x < w * ch; x++) { const a = x >= ch ? cur[x - ch] : 0, u = prev[x], c = x >= ch ? prev[x - ch] : 0, e = a + u - c, pa = Math.abs(e - a), pb = Math.abs(e - u), pc = Math.abs(e - c); cur[x] = (raw[o + 1 + x] + [0, a, u, (a + u) >> 1, pa <= pb && pa <= pc ? a : pb <= pc ? u : c][f]) & 255; }
    for (let x = 0; x < w; x++) g[y * w + x] = ch === 1 ? cur[x] : (cur[x * ch] * 299 + cur[x * ch + 1] * 587 + cur[x * ch + 2] * 114) / 1000 | 0;
    prev.set(cur);
  }
  return { g, w, h };
}
{
  const F = f => path.join(__dirname, "../../tests/notary", f), X = JSON.parse(fs.readFileSync(F("registered.json"))), im = grayOfPng(fs.readFileSync(F("registered.png")));
  const at = D.decodePhoto(im.g, im.w, im.h); let seal = 0, ring = 0;
  for (let k = 0; k < 8; k++) for (const v of [255, 60]) {
    const g = im.g.slice(); for (let y = 0; y < im.h; y++) for (let x = 0; x < im.w; x++) { const dx = x - at.cx, dy = y - at.cy, r = Math.hypot(dx, dy) / at.rimPx * 22.5; if (r < 14.9 || r > 29.6) continue; const a = ((Math.atan2(dy, dx) * 180 / Math.PI - 45 * k - 10 + 900) % 360) - 180; if (Math.abs(a) <= 22.5) g[y * im.w + x] = v; }
    const r = D.decodeDamaged(g, im.w, im.h); if (!r || V.hex(r.data) !== X.payload) continue; seal++;
    const o = D.decodeRegistrationDamaged(g, im.w, im.h, r); if (o && V.hex(o.data) === X.ring) ring++;
  }
  ok(seal === 16, "1/8 missing from both rings: the seal, " + seal + " of 16"); ok(ring === 16, "and the notary's ring, " + ring + " of 16");
  const w = draw(S.buildStream(sealData()), 11), i = D.decodeGray(w.g, w.w, w.h); ok(i && !D.decodeRegistrationDamaged(w.g, w.w, w.h, i), "an ordinary seal has no notary's ring");
}
console.log("damaged.test.js: " + n + " checks passed");
