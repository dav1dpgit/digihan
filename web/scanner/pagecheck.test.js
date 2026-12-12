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

  console.log(`page check: ${n} checks passed`);
})().catch(e => { console.error("FAILED:", e.message); process.exit(1); });
