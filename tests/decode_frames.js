// Decode the stress frames with the phone decoder (web/scanner/digihan.js) and print a table.
// Usage (from tests/, after make_frames.py):  node decode_frames.js          (the camera path)
//                                             node decode_frames.js photo    (the photo path)
//                                             node decode_frames.js still    (a photo as the page reads it: every way)
//                                             node decode_frames.js live     (a camera frame, with the second reading)
//   after make_screens.py:                    node decode_frames.js photo screens
const fs = require('fs'), path = require('path');
const src = fs.readFileSync(path.join(__dirname, '..', 'web', 'scanner', 'digihan.js'), 'utf8');
const mod = { exports: {} };
(new Function('module', 'exports', src + ';module.exports.I={decodeGray,decodePhoto,decodeDamaged,decodeStill};'))(mod, mod.exports);
const rows = JSON.parse(fs.readFileSync(path.join('frames', (process.argv[3] || 'manifest') + '.json')));
const I = mod.exports.I, colour = g => { const c = new Uint8Array(4 * g.length); g.forEach((v, i) => c.fill(v, 4 * i, 4 * i + 3)); return c; };
const decode = { photo: I.decodePhoto, still: (g, w, h) => I.decodeStill(colour(g), w, h),
                 live: (g, w, h) => I.decodeGray(g, w, h) || I.decodeDamaged(g, w, h) }[process.argv[2]] || I.decodeGray;
const by = new Map();
for (const r of rows) {
  const d = decode(new Uint8Array(fs.readFileSync(r.f)), r.w, r.h);
  const ok = !!d && Buffer.from(d.data).toString('hex') === r.payload;
  if (!by.has(r.cond)) by.set(r.cond, [0, 0, 0]);
  const v = by.get(r.cond); v[0] += ok ? 1 : 0; v[1]++; v[2] += d && !ok ? 1 : 0;   // v[2]: read as a different seal
}
let a = 0, n = 0, x = 0;
const other = o => o ? `   (${o} read as a different seal)` : '';
for (const [c, [k, m, o]] of by) { console.log(c.padEnd(34), `${k}/${m}${other(o)}`); a += k; n += m; x += o; }
console.log('TOTAL'.padEnd(34), `${a}/${n}${other(x)}`);
