// Read the frames of make_damaged.py as the scanner page does: the first reading, then, when it reads nothing, the second.
// Prints how many of each are read by the first alone and by the two together, and any read as other data.
// Usage (from tests/, after make_damaged.py):  node read_damaged.js
const fs = require('fs'), path = require('path');
const D = require(path.join(__dirname, '..', 'web', 'scanner', 'digihan.js')), hex = b => Buffer.from(b).toString('hex');
const rows = JSON.parse(fs.readFileSync(path.join('frames', 'damaged.json'))), sum = new Map(), T = { by: new Map(), wrong: 0, t1: 0, t2: 0, n2: 0, hit: 0, nhit: 0 };
const put = (k, i, v) => { if (!T.by.has(k)) T.by.set(k, [0, 0, 0, 0, 0, 0]); T.by.get(k)[i] += v ? 1 : 0; };
for (const r of rows) {
  const g = new Uint8Array(fs.readFileSync(r.f_)), a = performance.now(), one = D.decodeGray(g, r.w, r.h), b = performance.now();
  let two = one; T.t1 += b - a;
  if (!one) { two = D.decodeDamaged(g, r.w, r.h); const ms = performance.now() - b; T.t2 += ms; T.n2++; if (two) { T.hit += ms; T.nhit++; } }
  const ok1 = !!one && hex(one.data) === r.payload, ok2 = !!two && hex(two.data) === r.payload;
  if (two && !ok2) { T.wrong++; console.log('READ AS OTHER DATA', r.f_, hex(two.data)); }
  let r1 = false, r2 = false;
  if (r.ring && two) {
    const x = D.decodeRegistration(g, r.w, r.h, two); r1 = ok1 && !!x && hex(x.data) === r.ring;
    const y = x || D.decodeRegistrationDamaged(g, r.w, r.h, two); r2 = !!y && hex(y.data) === r.ring;
    if (y && !r2) { T.wrong++; console.log('RING READ AS OTHER DATA', r.f_); }
  }
  const all = r.how === 'none' ? 'ALL whole' : `ALL ${r.how === 'paper' ? 'under a printed slip' : 'blank, inked, cut or covered'}, ${r.f <= 0.125 ? 'up to 1/8' : '3/16'}`;
  for (const k of [all, `${r.kind.padEnd(11)} ${r.how.padEnd(6)} ${(r.f * 100).toFixed(1).padStart(5)}%`, 'camera: ' + r.cond + (r.how === 'none' ? ' (undamaged)' : '')]) { put(k, 0, 1); put(k, 1, ok1); put(k, 2, ok2); if (r.ring) { put(k, 3, 1); put(k, 4, r1); put(k, 5, r2); } }
}
for (const [k, [n, a, b, m, c, d]] of T.by) console.log(k.padEnd(50), `first ${a}/${n}`.padEnd(15), `both ${b}/${n}`.padEnd(15), m ? `the notary's ring: first ${c}/${m}, both ${d}/${m}` : '');
console.log(`read as other data: ${T.wrong} | first reading ${(T.t1 / rows.length).toFixed(0)} ms | second, when it runs, ${(T.t2 / T.n2).toFixed(0)} ms (${T.n2} times; ${(T.hit / Math.max(1, T.nhit)).toFixed(0)} ms when it reads)`);
