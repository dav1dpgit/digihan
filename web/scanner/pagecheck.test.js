// node web/scanner/pagecheck.test.js — the page check (release 0.7.11): genuine stamped PDFs match; pages changed
// after stamping, things added that can change what is shown, and PDFs changed after they were made do not.
// Fixtures: tests/pagecheck (see make_fixtures.py and README.md there).
const fs = require("fs"), path = require("path"), assert = require("assert");
const L = require("../sealer/vendor/pdf-lib.min.js"), C = require("./pagecheck.js"), D = require("./digihan.js");
const F = f => fs.readFileSync(path.join(__dirname, "..", "..", "tests", "pagecheck", f));
const N = s => L.PDFName.of(s);

// is this picture the seal with this data? as the scanner asks it (pagecheck.js leaves the reading to the caller)
const sealImage = hex => async pic => {
  const w = pic.dict.get(N("Width")).asNumber(), h = pic.dict.get(N("Height")).asNumber(), raw = L.decodePDFRawStream(pic).decode();
  const rgba = new Uint8ClampedArray(w * h * 4);
  for (let i = 0, j = 0; i < w * h; i++) { rgba[j++] = raw[3 * i]; rgba[j++] = raw[3 * i + 1]; rgba[j++] = raw[3 * i + 2]; rgba[j++] = 255; }
  const r = D.decodePicture(rgba, w, h);
  return r ? Buffer.from(r.data).toString("hex") === hex : null;
};
const payloadOf = b => (b.toString("latin1").match(/\/DigiHanPayload\s*\(([0-9a-f]{156})\)/) || [])[1];
// change a stamped PDF with pdf-lib and save it again
async function changed(bytes, f) {
  const d = await L.PDFDocument.load(bytes, { updateMetadata: false });
  await f(d, d.getPages());
  return Buffer.from(await d.save({ useObjectStreams: false }));
}
const draw900 = async (d, p) => { const font = await d.embedFont(L.StandardFonts.Helvetica);
  p.drawRectangle({ x: 60, y: 690, width: 400, height: 30, color: L.rgb(1, 1, 1) }); p.drawText("$900", { x: 72, y: 700, size: 20, font }); };

(async () => {
  let n = 0;
  const doc = F("invoice.pdf");
  const want = async (stamped, status, note, seal) => {
    const r = await C.check(stamped, doc, L, seal || null);
    assert.strictEqual(r.status, status, note + ": " + r.text); n++;
    return r;
  };

  // the stamping page's layout (made by the stamping page itself)
  const cover = F("invoice_cover.pdf");
  await want(cover, "match", "cover page, as stamped");
  await want(F("invoice_cover_edited.pdf"), "differ", "cover page, $900 drawn on page 2");
  await want(await changed(cover, (d, p) => draw900(d, p[1])), "differ", "cover page, $900 drawn by pdf-lib");
  await want(await changed(cover, d => d.catalog.Pages().set(N("CropBox"), d.context.obj([0, 0, 300, 300]))), "differ", "a crop added to the page tree");
  await want(await changed(cover, (d, p) => p[1].node.set(N("Rotate"), L.PDFNumber.of(90))), "differ", "page 2 turned");
  await want(await changed(cover, d => d.catalog.set(N("OpenAction"), d.context.obj({ S: "JavaScript", JS: L.PDFString.of("1") }))), "differ", "a script on opening");
  await want(await changed(cover, d => d.catalog.set(N("OCProperties"), d.context.obj({ OCGs: [], D: {} }))), "differ", "layers");
  await want(await changed(cover, d => d.addPage()), "differ", "a page added");
  await want(await changed(cover, (d, p) => { const a = d.context.register(d.context.obj({ Type: "Annot", Subtype: "FreeText", Rect: [50, 50, 300, 100], Contents: L.PDFString.of("Paid") }));
    p[1].node.set(N("Annots"), d.context.obj([a])); }), "differ", "a note on page 2");
  await want(await changed(cover, (d, p) => { const a = d.context.register(d.context.obj({ Type: "Annot", Subtype: "Link", Rect: [0, 0, 9, 9], A: { S: "JavaScript", JS: L.PDFString.of("1") } }));
    p[0].node.set(N("Annots"), d.context.obj([a])); }), "differ", "a script on the first page");
  await want(await changed(cover, () => {}), "match", "saved again unchanged");
  await want(await changed(cover, d => d.removePage(1)), "none", "only the first page left");

  // the seal on the page (sign_pdf.py)
  const stamped = F("invoice_stamped.pdf"), seal = sealImage(payloadOf(stamped));
  await want(stamped, "match", "seal on the page, as stamped", seal);
  await want(F("invoice_edited.pdf"), "differ", "seal on the page, $900 drawn over the amount", seal);
  await want(stamped, "none", "the seal picture cannot be confirmed without a reader", null);
  await want(stamped, "differ", "a different seal in the seal's place", async () => false);

  // changed after it was made: a part written twice, read differently by a viewer and by this check
  const t = stamped.toString("latin1"), m = t.match(/\n(\d+) 0 obj\n<<\n\/Contents/) || t.match(/\n(\d+) 0 obj/);
  const twice = Buffer.concat([stamped, Buffer.from("\n" + m[1] + " 0 obj\n<< /Type /Example >>\nendobj\n", "latin1")]);
  assert.strictEqual(C.rewritten(twice), "a part written twice"); n++;
  assert.strictEqual(C.rewritten(stamped), null); n++;
  assert.strictEqual(C.rewritten(cover), null); n++;

  // every set of seal data, outside attached files
  assert.deepStrictEqual(C.payloads(stamped), [payloadOf(stamped)]); n++;
  const other = "ab".repeat(78), two = Buffer.concat([stamped, Buffer.from("\n999 0 obj\n<< /DigiHanPayload (" + other + ") >>\nendobj\n", "latin1")]);
  assert.strictEqual(new Set(C.payloads(two)).size, 2); n++;

  // the seal drawing: numbers, names and operators only
  assert.deepStrictEqual(C.drawing(C.tokens(Buffer.from("q 2 0 0 2 10 20 cm /Im1 Do Q"))), [{ name: "Im1", m: [2, 0, 0, 2, 10, 20] }]); n++;
  assert.strictEqual(C.drawing(C.tokens(Buffer.from("q BT /F1 12 Tf (PAID) Tj ET Q"))), null); n++;
  assert.strictEqual(C.drawing(C.tokens(Buffer.from("q 1 0 0 1 0 0 cm /Im1 Do"))), null); n++;

  // ---- release 0.7.12: a picture ----
  // a PNG's pixels (8-bit RGB or RGBA, not interlaced), for the test; the scanner asks the browser
  const zlib = require("zlib");
  const pngPixels = b => {
    let i = 8, w, h, ct, idat = [];
    while (i < b.length) { const len = b.readUInt32BE(i), t = b.toString("latin1", i + 4, i + 8), d = b.subarray(i + 8, i + 8 + len);
      if (t === "IHDR") { w = d.readUInt32BE(0); h = d.readUInt32BE(4); ct = d[9]; } if (t === "IDAT") idat.push(d); if (t === "IEND") break; i += 12 + len; }
    const ch = ct === 6 ? 4 : 3, raw = zlib.inflateSync(Buffer.concat(idat)), st = w * ch, out = new Uint8ClampedArray(w * h * 4), cur = new Uint8Array(st), prev = new Uint8Array(st);
    for (let y = 0; y < h; y++) {
      const f = raw[y * (st + 1)], line = raw.subarray(y * (st + 1) + 1, (y + 1) * (st + 1));
      for (let x = 0; x < st; x++) {
        const a = x >= ch ? cur[x - ch] : 0, up = prev[x], c = x >= ch ? prev[x - ch] : 0;
        const p = a + up - c, pa = Math.abs(p - a), pb = Math.abs(p - up), pc = Math.abs(p - c);
        cur[x] = (line[x] + [0, a, up, (a + up) >> 1, pa <= pb && pa <= pc ? a : pb <= pc ? up : c][f]) & 255;
      }
      for (let x = 0; x < w; x++) { const o = (y * w + x) * 4; out[o] = cur[x * ch]; out[o + 1] = cur[x * ch + 1]; out[o + 2] = cur[x * ch + 2]; out[o + 3] = ch === 4 ? cur[x * ch + 3] : 255; }
      prev.set(cur);
    }
    return { w, h, rgba: out };
  };
  const opts = { decodePicture: async b => pngPixels(Buffer.from(b)) };
  const pic = async (stamped, signed, status, note) => {
    const r = await C.check(stamped, signed, L, null, opts);
    assert.strictEqual(r.status, status, note + ": " + r.text); n++; return r;
  };
  const jpg = F("picture.jpg"), png = F("picture.png"), jcover = F("picture_cover.pdf"), pcover = F("picture_png_cover.pdf");
  await pic(jcover, jpg, "match", "a JPEG picture on page 2, as stamped");
  await pic(pcover, png, "match", "a PNG picture on page 2, as stamped");
  await pic(jcover, png, "differ", "page 2 against another picture");
  await pic(await changed(jcover, (d, p) => draw900(d, p[1])), jpg, "differ", "words drawn over the picture");
  await pic(await changed(jcover, (d, p) => p[1].node.set(N("Rotate"), L.PDFNumber.of(180))), jpg, "differ", "the picture page turned");
  await pic(await changed(jcover, d => d.catalog.Pages().set(N("Rotate"), L.PDFNumber.of(90))), jpg, "differ", "every page turned, from the page tree");
  await pic(await changed(jcover, (d, p) => { const a = d.context.register(d.context.obj({ Type: "Annot", Subtype: "Stamp", Rect: [100, 300, 400, 400], Name: "Approved" }));
    p[1].node.set(N("Annots"), d.context.obj([a])); }), jpg, "differ", "a stamp note over the picture");
  await pic(await changed(jcover, (d, p) => { const ctx = d.context, res = ctx.lookup(p[1].node.get(N("Resources"))), xo = ctx.lookup(res.get(N("XObject")));
    for (const [k, v] of xo.entries()) { const im = ctx.lookup(v); if (im.dict.get(N("Filter")) && im.dict.get(N("Filter")).decodeText() === "DCTDecode") {
      xo.set(k, ctx.register(ctx.stream(F("picture.jpg").subarray(0, F("picture.jpg").length - 2), { Type: "XObject", Subtype: "Image", Width: 800, Height: 600, BitsPerComponent: 8, ColorSpace: "DeviceRGB", Filter: "DCTDecode" }))); } } }),
    jpg, "differ", "the JPEG on page 2 swapped for other bytes");
  assert.strictEqual(C.jpegOrientation(jpg), 1); n++;

  // the stamped picture against the signed picture: 8 x 8 blocks, outside the seal's corner
  const W = 64, H = 48, flat = v => { const a = new Uint8ClampedArray(W * H * 4).fill(v); return a; };
  const base = flat(200), noisy = flat(200); for (let i = 0; i < noisy.length; i += 4) noisy[i] = 200 + ((i / 4) % 5) - 2;
  assert.strictEqual(C.pictureDiff(base, base, W, H, [], false).ok, true); n++;
  assert.strictEqual(C.pictureDiff(base, noisy, W, H, [], false).ok, true); n++;                    // decoders' rounding
  const marked = flat(200); for (let y = 10; y < 18; y++) for (let x = 10; x < 18; x++) { const o = (y * W + x) * 4; marked[o] = marked[o + 1] = marked[o + 2] = 20; }
  assert.strictEqual(C.pictureDiff(base, marked, W, H, [], true).ok, false); n++;                   // a mark, even in a JPEG
  assert.strictEqual(C.pictureDiff(base, marked, W, H, [{ cx: 14, cy: 14, r: 9 }], false).ok, true); n++;   // under the seal's corner
  const faint = flat(200); for (let i = 0; i < faint.length; i += 4) faint[i] = faint[i + 1] = faint[i + 2] = 194;
  assert.strictEqual(C.pictureDiff(base, faint, W, H, [], true).ok, true); n++;                     // in a JPEG, a change below its noise is not found
  assert.strictEqual(C.pictureDiff(base, faint, W, H, [], false).ok, false); n++;                   // in a PNG it is

  // the files a PDF viewer lists as attached
  const names = async b => (await C.listAttached(L, b)).map(f => f.name);
  assert.deepStrictEqual(await names(jcover), ["picture.jpg", "digihan-registration.json", "digihan-center.png"]); n++;
  const decoy = await changed(jcover, async d => { await d.attach(Buffer.from("not the picture"), "picture.jpg", { mimeType: "image/jpeg" }); });
  const listed = await C.listAttached(L, decoy);
  assert.strictEqual(listed.filter(f => f.name === "picture.jpg").length, 2); n++;
  assert.ok(listed.some(f => f.name === "picture.jpg" && Buffer.from(f.bytes).equals(jpg))); n++;
  await pic(decoy, jpg, "match", "a file attached does not change the pages shown");

  // release 0.12.0: a signed PDF that opens without a password but limits printing or copying (pdfopen.js): with object
  // streams; saved for fast web view, where pdf-lib does not notice the encryption; and one that needs a password
  const O = require("./pdfopen.js");
  for (const f of ["limited", "limited_web"]) {
    const signed = F(f + ".pdf"), stamped = F(f + "_cover.pdf"), o = await O.open(new Uint8Array(signed), L);
    assert.deepStrictEqual([o.state, o.limited, o.doc.getPageCount()], ["open", true, 3]); n++;
    assert.strictEqual((await C.check(stamped, signed, L, null)).status, "match", f); n++;
    const edited = await changed(stamped, async (d, p) => draw900(d, p[2]));
    assert.strictEqual((await C.check(edited, signed, L, null)).status, "differ", f + ", a page changed"); n++;
  }
  const locked = new Uint8Array(F("needs_password.pdf")), lo = await O.open(locked, L);
  assert.deepStrictEqual([lo.state, lo.doc], ["password", null]); n++;
  const lr = await C.check(F("needs_password_cover.pdf"), locked, L, null);
  assert.ok(lr.status === "none" && /needs a password to open\./.test(lr.text), lr.text); n++;
  const added = await C.check(await changed(F("needs_password_cover.pdf"), async d => { d.addPage([612, 792]); }), locked, L, null);
  assert.ok(added.status === "none" && /cannot be checked against it/.test(added.text), added.text); n++;
  const plain = await O.open(new Uint8Array(F("invoice.pdf")), L);
  assert.deepStrictEqual([plain.state, plain.limited], ["open", false]); n++;
  const early = new Uint8Array(Buffer.concat([Buffer.from("\r\n"), F("invoice.pdf")]));                    // a few bytes before the header
  assert.ok(O.isPdf(early) && (await O.open(early, L)).state === "open"); n++;
  assert.strictEqual((await O.open(new Uint8Array(Buffer.from("not a PDF")), L)).state, "not-pdf"); n++;
  const wrap = await L.PDFDocument.create(); wrap.addPage([200, 200]); await wrap.attach(F("limited_web.pdf"), "inner.pdf");   // the mark is an attached file's
  const wo = await O.open(await wrap.save({ useObjectStreams: false }), L); assert.deepStrictEqual([wo.state, wo.limited], ["open", false]); n++;

  console.log(`page check: ${n} checks passed`);
})().catch(e => { console.error("FAILED:", e.message); process.exit(1); });
