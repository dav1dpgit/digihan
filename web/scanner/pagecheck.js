// DigiHan page check (release 0.7.11). A stamped PDF shows pages, but only the file attached inside it is signed:
// anyone holding the stamped PDF can change the pages it shows without touching the seal or the attached file.
// This compares the pages a stamped PDF shows with the pages of the signed file inside it, object by object
// (text, fonts, pictures, page size and crop, annotations), so that a page changed after stamping is found.
//
// Two layouts:
//   cover page (the stamping page; sign_pdf.py for files with e-signatures): page 1 is the stamp's own page, and
//     pages 2 on are copies of the signed file's pages. Page 1's words are not part of the signature.
//   seal on the page (sign_pdf.py): every page is the signed file's page, and one of them also carries the seal,
//     drawn at the place the file records (DigiHanSealBox). On that page, the seal is the only thing allowed to be
//     added: the drawing may only place one picture there, and the caller confirms that picture is the seal.
// Anything in the stamped PDF that can change what is shown and that the signed file does not have (scripts, an
// action on opening, form fields, layers, a file list shown instead of the pages) is a difference too.
//
// Release 0.7.12: a picture. A stamped PDF of a picture shows it on page 2: the picture drawn there must be the signed
// picture itself (a JPEG's exact bytes; a PNG's exact pixels), upright and whole, with nothing drawn over it. A
// stamped picture (the picture with the seal in a corner) is compared with the signed picture outside the seal's
// corner (pictureDiff; the scanner decodes the two pictures). attachedFiles lists the files a PDF viewer shows as
// attached, so that a file that is not part of the stamp can be named.
//
// Release 0.12.0: a signed PDF that opens without a password but limits printing or copying is opened (pdfopen.js) and
// its pages compared like any other's.
//
// Needs pdf-lib (PDFLib), passed in, and pdfopen.js (DHF). Runs in browsers and in Node.
"use strict";

const DHC = (() => {
  const INHERIT = ["Resources", "MediaBox", "CropBox", "Rotate"];
  const STREAM_KEYS = new Set(["Length", "Filter", "DecodeParms", "DL"]);
  const MAX = 400000;                                   // objects compared, at most
  const MM = 72 / 25.4;
  const WS = new Set([0, 9, 10, 12, 13, 32]);
  const DELIM = new Set([40, 41, 60, 62, 91, 93, 123, 125, 47, 37]);   // ( ) < > [ ] { } / %
  const td = new TextDecoder("latin1");
  const RISKY = { OpenAction: "an action when the PDF opens", AA: "actions", AcroForm: "form fields",
    OCProperties: "layers that can show or hide parts of pages", Collection: "a file list shown instead of the pages" };

  const bytesEq = (a, b) => { if (a.length !== b.length) return false; for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false; return true; };
  const near = (x, y) => Math.abs(x - y) <= 1e-6 * Math.max(1, Math.abs(x), Math.abs(y));
  const isPdf = b => td.decode(b.subarray(0, 1024)).indexOf("%PDF-") >= 0;
  const range = (a, b) => a === b ? "page " + a : "pages " + a + " to " + b;

  // object-by-object comparison of two documents' objects; references are followed, each pair once
  function comparer(L, A, B) {
    const pairs = new Set(); let n = 0;
    const nm = s => L.PDFName.of(s);
    const entries = (d, skip) => {
      const m = new Map();
      for (const [k, v] of d.entries()) { const s = k.decodeText(); if (!skip || !skip.has(s)) m.set(s, v); }
      return m;
    };
    // a page as a viewer sees it: its own entries and the ones it inherits from the page tree, without Parent
    const pageEntries = p => {
      const m = entries(p, new Set(["Parent"]));
      for (const k of INHERIT) if (!m.has(k)) { const v = p.getInheritableAttribute(nm(k)); if (v !== undefined) m.set(k, v); }
      return m;
    };
    const mapsEq = (ma, mb) => {
      if (ma.size !== mb.size) return false;
      for (const [k, v] of ma) { if (!mb.has(k) || !eq(v, mb.get(k))) return false; }
      return true;
    };
    const optEq = (a, b) => (a === undefined && b === undefined) || (a !== undefined && b !== undefined && eq(a, b));
    function streamEq(a, b) {
      if (!(a instanceof L.PDFStream && b instanceof L.PDFStream)) return false;
      if (!mapsEq(entries(a.dict, STREAM_KEYS), entries(b.dict, STREAM_KEYS))) return false;
      const F = nm("Filter"), P = nm("DecodeParms");
      if (bytesEq(a.getContents(), b.getContents()) && optEq(a.dict.get(F), b.dict.get(F)) && optEq(a.dict.get(P), b.dict.get(P))) return true;
      try { return bytesEq(L.decodePDFRawStream(a).decode(), L.decodePDFRawStream(b).decode()); } catch (e) { return false; }
    }
    function eq(a, b) {
      if (++n > MAX) throw new Error("too large");
      if (a instanceof L.PDFRef && b instanceof L.PDFRef) {
        const key = a.tag + "|" + b.tag;
        if (pairs.has(key)) return true;
        pairs.add(key);
      }
      if (a instanceof L.PDFRef) a = A.lookup(a);
      if (b instanceof L.PDFRef) b = B.lookup(b);
      if (a === undefined || b === undefined) return a === b;
      if (a instanceof L.PDFPageLeaf || b instanceof L.PDFPageLeaf)
        return a instanceof L.PDFPageLeaf && b instanceof L.PDFPageLeaf && mapsEq(pageEntries(a), pageEntries(b));
      if (a instanceof L.PDFStream || b instanceof L.PDFStream) return streamEq(a, b);
      if (a instanceof L.PDFDict) return b instanceof L.PDFDict && mapsEq(entries(a), entries(b));
      if (a instanceof L.PDFArray) {
        if (!(b instanceof L.PDFArray) || a.size() !== b.size()) return false;
        for (let i = 0; i < a.size(); i++) if (!eq(a.get(i), b.get(i))) return false;
        return true;
      }
      if (a instanceof L.PDFName) return b instanceof L.PDFName && a.decodeText() === b.decodeText();
      if (a instanceof L.PDFNumber) return b instanceof L.PDFNumber && near(a.asNumber(), b.asNumber());
      const str = x => x instanceof L.PDFString || x instanceof L.PDFHexString;
      if (str(a)) return str(b) && bytesEq(a.asBytes(), b.asBytes());
      if (a instanceof L.PDFBool) return b instanceof L.PDFBool && a.asBoolean() === b.asBoolean();
      if (a instanceof L.PDFNull) return b instanceof L.PDFNull;
      return a.constructor === b.constructor && a.toString() === b.toString();
    }
    return { eq, pageEntries, entries, pairs };
  }

  // the seal drawing on a page (seal on the page layout): numbers, names and operators only; anything else is refused
  function tokens(b) {
    const out = []; let i = 0;
    while (i < b.length) {
      const c = b[i];
      if (WS.has(c)) { i++; continue; }
      if (c === 37) { while (i < b.length && b[i] !== 10 && b[i] !== 13) i++; continue; }        // a comment
      let j = i + 1;
      if (c === 47) {                                                                            // a name
        while (j < b.length && !WS.has(b[j]) && !DELIM.has(b[j])) j++;
        out.push({ name: td.decode(b.subarray(i + 1, j)).replace(/#([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))) });
        i = j; continue;
      }
      if (DELIM.has(c)) return null;                    // a string, an array, a dictionary: not in a seal drawing
      while (j < b.length && !WS.has(b[j]) && !DELIM.has(b[j])) j++;
      const t = td.decode(b.subarray(i, j)); i = j;
      out.push(/^[+-]?(\d+\.?\d*|\.\d+)$/.test(t) ? { num: +t } : { op: t });
    }
    return out;
  }
  const OPS = { q: [], Q: [], cm: [1, 1, 1, 1, 1, 1], re: [1, 1, 1, 1], W: [], "W*": [], n: [], BT: [], ET: [], Tf: [0, 1], TL: [1], Do: [0] };
  const mul = (m, t) => [m[0] * t[0] + m[1] * t[2], m[0] * t[1] + m[1] * t[3], m[2] * t[0] + m[3] * t[2], m[2] * t[1] + m[3] * t[3],
    m[4] * t[0] + m[5] * t[2] + t[4], m[4] * t[1] + m[5] * t[3] + t[5]];
  // the pictures the drawing places, each with its matrix; null if the drawing does anything else
  function drawing(tk) {
    if (!tk) return null;
    let m = [1, 0, 0, 1, 0, 0], args = [], text = false; const stack = [], draws = [];
    for (const t of tk) {
      if (!t.op) { args.push(t); continue; }
      const want = OPS[t.op];
      if (!want || args.length !== want.length || !want.every((k, i) => k === 1 ? args[i].num !== undefined : args[i].name !== undefined)) return null;
      if (t.op === "q") stack.push(m);
      else if (t.op === "Q") { if (!stack.length) return null; m = stack.pop(); }
      else if (t.op === "cm") m = mul(args.map(x => x.num), m);
      else if (t.op === "BT") { if (text) return null; text = true; }
      else if (t.op === "ET") { if (!text) return null; text = false; }
      else if (t.op === "Do") draws.push({ name: args[0].name, m });
      args = [];
    }
    return args.length || stack.length || text ? null : draws;
  }

  function contentsOf(L, ctx, page) {                   // the page's content streams, decoded, in order
    let c = page.get(L.PDFName.of("Contents"));
    if (c === undefined) return [];
    c = ctx.lookup(c);
    const list = c instanceof L.PDFArray ? c.asArray().map(x => ctx.lookup(x)) : [c];
    return list.map(s => L.decodePDFRawStream(s).decode());
  }
  const join = (list, always) => {                      // streams joined as one drawing: viewers read a gap between them
    const parts = [];
    for (const s of list) { parts.push(s); if (always || !s.length || s[s.length - 1] !== 10) parts.push(new Uint8Array([10])); }
    const out = new Uint8Array(parts.reduce((t, p) => t + p.length, 0)); let k = 0;
    for (const p of parts) { out.set(p, k); k += p.length; }
    return out;
  };
  const trim = b => { let i = 0, j = b.length; while (i < j && WS.has(b[i])) i++; while (j > i && WS.has(b[j - 1])) j--; return b.subarray(i, j); };

  // a page of the seal on the page layout: the signed file's page, and on the seal page, wrapped in q ... Q and
  // followed by the seal drawing. sign_pdf.py (pypdf) adds the seal picture and a font to the page's resources, and
  // pages that share one resources dictionary all get them: on any page, a font or a picture the page's own drawing
  // never names is allowed (it draws nothing); the one picture the seal drawing places must be the seal.
  // Returns true, false, or "unread" (the picture in the seal's place could not be read as a seal either way).
  async function pageEq(L, S, O, sp, op, seal, cmp) {
    const se = cmp.pageEntries(sp.node), oe = cmp.pageEntries(op.node);
    for (const k of new Set([...se.keys(), ...oe.keys()])) {
      if (k === "Contents" || k === "Resources") continue;
      if (!se.has(k) || !oe.has(k) || !cmp.eq(oe.get(k), se.get(k))) return false;
    }
    const oc = contentsOf(L, O.context, op.node);
    let drawn = null;
    if (!seal) {
      const a = oe.get("Contents"), b = se.get("Contents");
      if ((a === undefined) !== (b === undefined) || (a !== undefined && !cmp.eq(a, b))) return false;
    } else {
      const sc = contentsOf(L, S.context, sp.node);
      let draw;
      if (oc.length) {
        if (sc.length !== 2) return false;
        const w = trim(sc[0]);
        if (w.length < 3 || w[0] !== 113 || !WS.has(w[1]) || w[w.length - 1] !== 81 || !WS.has(w[w.length - 2])) return false;   // q ... Q
        const mid = trim(w.subarray(2, w.length - 1));
        if (!bytesEq(mid, trim(join(oc, false))) && !bytesEq(mid, trim(join(oc, true)))) return false;
        draw = sc[1];
      } else {
        if (sc.length !== 1) return false;
        draw = sc[0];
      }
      const draws = drawing(tokens(draw));
      if (!draws || draws.length !== 1) return false;
      // the picture sits in the seal box, upright, at the seal's size
      const mb = S.context.lookup(se.get("MediaBox")), v = mb.asArray().map(x => S.context.lookup(x).asNumber());
      const [x, y, size] = seal.box, m = draws[0].m, H = v[3] - v[1];
      const ex = v[0] + x * MM, ey = v[1] + H - (y + size) * MM, es = size * MM;
      if (Math.abs(m[1]) > 1e-3 || Math.abs(m[2]) > 1e-3 || Math.abs(m[0] - es) > 1 || Math.abs(m[3] - es) > 1
          || Math.abs(m[4] - ex) > 1.5 || Math.abs(m[5] - ey) > 1.5) return false;
      drawn = draws[0].name;
    }
    // the resources: the signed page's, unchanged, plus what the page's own drawing never names
    const a = oe.get("Resources"), b = se.get("Resources");
    if (a === undefined && b === undefined) return !drawn;
    const sr = b !== undefined ? S.context.lookup(b) : null, or = a !== undefined ? O.context.lookup(a) : null;
    if (!(sr instanceof L.PDFDict) || (or !== null && !(or instanceof L.PDFDict))) return false;
    const own = td.decode(join(oc, true));
    const named = n => new RegExp("/" + n.replace(/[^A-Za-z0-9]/g, c => "\\" + c) + "(?![^\\s()<>\\[\\]{}/%])").test(own);
    const isImage = val => { const pic = S.context.lookup(val), st = pic instanceof L.PDFStream ? S.context.lookup(pic.dict.get(L.PDFName.of("Subtype"))) : null;
      return st instanceof L.PDFName && st.decodeText() === "Image" ? pic : null; };
    let unread = false, found = !drawn;
    for (const cat of new Set([...cmp.entries(sr).keys(), ...(or ? cmp.entries(or).keys() : [])])) {
      if (cat === "ProcSet") continue;
      const sv = sr.get(L.PDFName.of(cat)), ov = or ? or.get(L.PDFName.of(cat)) : undefined;
      if (sv === undefined) return false;                                   // something of the signed page's was removed
      const sd = S.context.lookup(sv), od = ov !== undefined ? O.context.lookup(ov) : null;
      if (!(sd instanceof L.PDFDict)) { if (ov === undefined || !cmp.eq(ov, sv)) return false; continue; }
      if (od !== null && !(od instanceof L.PDFDict)) return false;
      const sm = cmp.entries(sd), om = od ? cmp.entries(od) : new Map();
      for (const [k, val] of om) if (!sm.has(k) || !cmp.eq(val, sm.get(k))) return false;
      for (const [k, val] of sm) {
        if (om.has(k)) continue;
        if (cat === "XObject" && k === drawn) {
          const pic = isImage(val); if (!pic) return false;
          const r = seal.sealImage ? await seal.sealImage(pic) : null;
          if (r === false) return false;
          if (r !== true) unread = true;
          found = true; continue;
        }
        if (named(k) || !(cat === "Font" || (cat === "XObject" && isImage(val)))) return false;
      }
    }
    return !found ? false : unread ? "unread" : true;
  }

  // A PDF can be changed after it is made by adding to its end: a part written again replaces the earlier one.
  // A file can also be made so that a PDF viewer and this check read different versions of a part (a viewer goes by
  // the file's index, pdf-lib by the last version in the file). The stamping page and sign_pdf.py write every part
  // once and use no object streams, so a part written twice, or an object stream, means the PDF was changed after it
  // was made, and a match cannot be confirmed. Stream data (an attached file, say) is skipped, not read as parts.
  // each part (object) written in the file, in file order, with its dictionary's text; stream data is skipped
  // release 0.8.0: a stream's length given as a reference to another part ("/Length 12 0 R") is looked up, so the
  // data of an attached file (a whole stamped PDF, say, with its own parts and "endstream" words) is skipped whole
  function lengthOf(t, dict) {
    let lm = dict.match(/\/Length\s+(\d+)(?!\s+\d+\s+R)/); if (lm) return parseInt(lm[1], 10);
    lm = dict.match(/\/Length\s+(\d+)\s+(\d+)\s+R/); if (!lm) return null;
    const re = new RegExp("(?:^|[^0-9])" + lm[1] + "\\s+" + lm[2] + "\\s+obj\\s*(\\d+)\\s*endobj", "g"), got = new Set(); let m;
    while ((m = re.exec(t))) got.add(m[1]);
    return got.size === 1 ? parseInt([...got][0], 10) : null;
  }
  function parts(t, visit) {
    const re = /(\d+)\s+(\d+)\s+obj\b/g; let m;
    while ((m = re.exec(t))) {
      const end = t.indexOf("endobj", m.index), sre = />>\s*stream\r?\n/g; sre.lastIndex = m.index;
      const sm = sre.exec(t), isStream = !!sm && (end < 0 || sm.index < end);
      const dict = t.slice(m.index, isStream ? sm.index + 2 : end < 0 ? t.length : end);
      let data = null;
      if (isStream) {
        const s0 = sm.index + sm[0].length, len = lengthOf(t, dict);
        const e = len !== null ? s0 + len : t.indexOf("endstream", s0);
        data = [s0, e < 0 ? t.length : e, len !== null];
      }
      if (visit(m[1], dict, data) === false) return;
      if (data) re.lastIndex = Math.max(re.lastIndex, data[1]);
      else if (end >= 0) re.lastIndex = Math.max(re.lastIndex, end);
    }
  }
  // the parts written in the file itself (never those inside an attached file's data): {num, dict, data: [start, end,
  // its length was given] or null}. The scanner reads seal data, pictures and attached files only from these.
  function objects(b) {
    const out = [];
    parts(td.decode(b), (num, dict, data) => { out.push({ num, dict, data }); });
    return out;
  }
  function rewritten(b) {
    const seen = new Set(); let how = null;
    parts(td.decode(b), (num, dict) => {
      if (seen.has(num)) { how = "a part written twice"; return false; }
      seen.add(num);
      if (/\/Type\s*\/ObjStm\b/.test(dict)) { how = "an object stream"; return false; }
    });
    return how;
  }
  // every set of seal data (DigiHanPayload) written in the file's parts, as hex; attached files are not read
  // release 0.8.0: key "DigiHanRegistrationRing" for a registered seal's notary ring (78 bytes, as the payload)
  function payloads(b, key) {
    const out = [], name = key === "DigiHanRegistrationRing" ? key : "DigiHanPayload";
    parts(td.decode(b), (num, dict) => {
      const re = new RegExp("/" + name + "\\s*(?:\\(([0-9a-fA-F]{156})\\)|<([0-9a-fA-F\\s]+)>)", "g"); let m;
      while ((m = re.exec(dict))) {
        if (m[1]) { out.push(m[1].toLowerCase()); continue; }
        const h = m[2].replace(/\s+/g, ""); let s = "";
        for (let i = 0; i + 1 < h.length; i += 2) s += String.fromCharCode(parseInt(h.slice(i, i + 2), 16));
        s = s.replace(/^\xfe\xff/, "").replace(/\u0000/g, "");
        out.push(/^[0-9a-f]{156}$/i.test(s) ? s.toLowerCase() : "unreadable");
      }
    });
    return out;
  }

  // ---- release 0.7.12: a picture ----
  const isJpegB = b => b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
  const isPicture = b => { const t = td.decode(b.subarray(0, 16));
    return isJpegB(b) || /^\x89PNG/.test(t) || /^GIF8/.test(t) || (/^RIFF/.test(t) && t.slice(8, 12) === "WEBP") || /^BM/.test(t)
      || (t.slice(4, 8) === "ftyp" && /^(heic|heix|hevc|mif1|msf1|avif)/.test(t.slice(8, 12))); };
  const isPngB = b => b.length > 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47;
  function jpegOrientation(b) {                         // the EXIF turn (1 to 8), as the stamping page reads it
    try {
      let i = 2;
      while (i + 4 <= b.length && b[i] === 0xff) {
        const m = b[i + 1];
        if (m === 0xff) { i++; continue; }
        if (m === 0x01 || (m >= 0xd0 && m <= 0xd8)) { i += 2; continue; }
        const len = ((b[i + 2] << 8) | b[i + 3]) + 2;
        if (m === 0xda || len < 4 || i + len > b.length) break;
        const p = i + 4, end = i + len;
        if (m === 0xe1 && String.fromCharCode(b[p], b[p + 1], b[p + 2], b[p + 3]) === "Exif" && !b[p + 4] && !b[p + 5]) {
          const t = p + 6, le = b[t] === 0x49 && b[t + 1] === 0x49;
          if (!le && !(b[t] === 0x4d && b[t + 1] === 0x4d)) return 1;
          const u16 = k => le ? b[k] | (b[k + 1] << 8) : (b[k] << 8) | b[k + 1];
          const u32 = k => (le ? (b[k] | (b[k + 1] << 8) | (b[k + 2] << 16) | (b[k + 3] << 24)) : ((b[k] << 24) | (b[k + 1] << 16) | (b[k + 2] << 8) | b[k + 3])) >>> 0;
          const ifd = t + u32(t + 4); if (ifd + 2 > end) return 1;
          for (let e = 0, n = u16(ifd); e < n; e++) {
            const q = ifd + 2 + 12 * e; if (q + 12 > end) break;
            if (u16(q) === 0x0112) { const o = u16(q + 8); return o >= 1 && o <= 8 ? o : 1; }
          }
          return 1;
        }
        i += len;
      }
    } catch (e) {}
    return 1;
  }
  // the turn the stamping page draws for EXIF orientation o (its PDF_TURN): the signs of a, b, c, d
  const TURN = [null, [1, 0, 0, 1], [-1, 0, 0, 1], [-1, 0, 0, -1], [1, 0, 0, -1], [0, -1, -1, 0], [0, -1, 1, 0], [0, 1, 1, 0], [0, 1, -1, 0]];
  const boxOf = m => { const xs = [m[4], m[4] + m[0], m[4] + m[2], m[4] + m[0] + m[2]], ys = [m[5], m[5] + m[1], m[5] + m[3], m[5] + m[1] + m[3]];
    return [Math.min(...xs), Math.min(...ys), Math.max(...xs), Math.max(...ys)]; };
  // a PDF image's pixels, as RGBA (pdf-lib's own pictures: 8-bit RGB or grey, Flate, an SMask for transparency)
  function pdfPixels(L, ctx, pic) {
    const d = pic.dict, get = k => { const v = d.get(L.PDFName.of(k)); return v === undefined ? undefined : ctx.lookup(v); };
    const w = get("Width").asNumber(), h = get("Height").asNumber(), cs = get("ColorSpace");
    if ((get("BitsPerComponent") || { asNumber: () => 8 }).asNumber() !== 8 || get("DecodeParms") !== undefined) return null;
    const colors = cs instanceof L.PDFName && cs.decodeText() === "DeviceGray" ? 1 : cs instanceof L.PDFName && cs.decodeText() === "DeviceRGB" ? 3 : 0;
    if (!colors) return null;
    const px = L.decodePDFRawStream(pic).decode(); if (px.length < w * h * colors) return null;
    let alpha = null; const sm = get("SMask");
    if (sm instanceof L.PDFStream) { const a = pdfPixels(L, ctx, sm); if (!a || a.w !== w || a.h !== h) return null; alpha = a.rgba; }
    const rgba = new Uint8ClampedArray(w * h * 4);
    for (let i = 0; i < w * h; i++) {
      const o = i * colors; rgba[4 * i] = px[o]; rgba[4 * i + 1] = px[o + (colors > 1 ? 1 : 0)]; rgba[4 * i + 2] = px[o + (colors > 1 ? 2 : 0)];
      rgba[4 * i + 3] = alpha ? alpha[4 * i] : 255;
    }
    return { w, h, rgba };
  }
  // the same pixels, within 2 levels (decoders round differently); a transparent pixel's colour does not show
  function samePixels(a, b) {
    if (!a || !b || a.w !== b.w || a.h !== b.h) return false;
    for (let i = 0; i < a.rgba.length; i += 4) {
      const al = a.rgba[i + 3], bl = b.rgba[i + 3];
      if (Math.abs(al - bl) > 2) return false;
      if (al === 0) continue;
      const t = al === 255 ? 2 : 2 + Math.ceil(510 / al);
      if (Math.abs(a.rgba[i] - b.rgba[i]) > t || Math.abs(a.rgba[i + 1] - b.rgba[i + 1]) > t || Math.abs(a.rgba[i + 2] - b.rgba[i + 2]) > t) return false;
    }
    return true;
  }
  // a stamped PDF of a picture (the stamping page): page 2 draws two pictures, the signed picture (upright, whole,
  // its own proportions, inside the page) and the line of words under it, which must not cover any of it
  async function picturePage(L, S, sp, signed, decode) {
    const ctx = S.context, page = sp[1].node, n = s => L.PDFName.of(s);
    // the page itself, as the stamping page makes it: not turned, not scaled, no notes or actions on it
    const rot = cmpEntries(L, page, "Rotate"), uu = page.get(n("UserUnit"));
    if (rot !== undefined && ctx.lookup(rot).asNumber() % 360 !== 0) return "page 2 is turned.";
    if (uu !== undefined && ctx.lookup(uu).asNumber() !== 1) return "page 2 is scaled.";
    const an = page.get(n("Annots")) !== undefined ? ctx.lookup(page.get(n("Annots"))) : undefined;   // pdf-lib leaves an empty list
    if ((an !== undefined && !(an instanceof L.PDFArray && an.size() === 0)) || page.get(n("AA")) !== undefined) return "page 2 has notes or actions on it.";
    const draws = drawing(tokens(join(contentsOf(L, ctx, page), true)));
    if (!draws || draws.length !== 2) return "page 2 has more on it than the signed picture and its line of words.";
    const res = ctx.lookup(cmpEntries(L, page, "Resources")), xo = res instanceof L.PDFDict ? ctx.lookup(res.get(n("XObject"))) : null;
    if (!(xo instanceof L.PDFDict)) return "page 2 does not show the signed picture.";
    const pics = draws.map(dr => { const v = xo.get(n(dr.name)), p = v === undefined ? null : ctx.lookup(v);
      const st = p instanceof L.PDFStream ? ctx.lookup(p.dict.get(n("Subtype"))) : null;
      return st instanceof L.PDFName && st.decodeText() === "Image" ? p : null; });
    if (pics.some(p => !p)) return "page 2 draws something other than pictures.";
    let want = null;
    if (isJpegB(signed)) {
      for (const p of pics) { const f = ctx.lookup(p.dict.get(n("Filter"))); if (f instanceof L.PDFName && f.decodeText() === "DCTDecode" && bytesEq(p.getContents(), signed)) want = p; }
    } else {
      const orig = decode ? await decode(signed) : null;
      if (!orig) return null;                           // the signed picture could not be decoded here: not compared
      for (const p of pics) { let px = null; try { px = pdfPixels(L, ctx, p); } catch (e) {} if (samePixels(px, orig)) want = p; }
    }
    if (!want) return "the picture on page 2 is not the signed picture.";
    const k = pics.indexOf(want), m = draws[k].m, o = isJpegB(signed) ? jpegOrientation(signed) : 1, t = TURN[o];
    const sg = x => Math.abs(x) < 1e-6 ? 0 : Math.sign(x);
    if (m.slice(0, 4).some((v, i) => sg(v) !== t[i])) return "the picture on page 2 is turned or flipped.";
    const pw = want.dict.get(n("Width")).asNumber(), ph = want.dict.get(n("Height")).asNumber();
    if (Math.abs(Math.hypot(m[0], m[1]) / Math.hypot(m[2], m[3]) - pw / ph) > 0.01 * (pw / ph)) return "the picture on page 2 is stretched.";
    const mbv = ctx.lookup(cmpEntries(L, page, "MediaBox")).asArray().map(x => ctx.lookup(x).asNumber());
    const cb = cmpEntries(L, page, "CropBox"), cbv = cb ? ctx.lookup(cb).asArray().map(x => ctx.lookup(x).asNumber()) : mbv;
    const vis = [Math.max(mbv[0], cbv[0]), Math.max(mbv[1], cbv[1]), Math.min(mbv[2], cbv[2]), Math.min(mbv[3], cbv[3])], bx = boxOf(m);
    if (bx[0] < vis[0] - 1 || bx[1] < vis[1] - 1 || bx[2] > vis[2] + 1 || bx[3] > vis[3] + 1) return "the picture on page 2 is cut off.";
    const lb = boxOf(draws[1 - k].m);
    if (Math.min(bx[2], lb[2]) - Math.max(bx[0], lb[0]) > 1 && Math.min(bx[3], lb[3]) - Math.max(bx[1], lb[1]) > 1) return "something is drawn over the picture on page 2.";
    if (k !== 0) return "something is drawn over the picture on page 2.";      // the picture is drawn first, the words after
    return true;
  }
  const cmpEntries = (L, page, k) => { const v = page.get(L.PDFName.of(k)); return v !== undefined ? v : page.getInheritableAttribute(L.PDFName.of(k)); };

  // A stamped picture against the signed picture, both upright, the same size, on white, as RGBA. masks: the seal's
  // corner, which the stamp covers ([{cx, cy, r}] circles and [{x0, y0, x1, y1}] boxes). Compared in 8 x 8 blocks: the
  // mean difference of a block's red, green and blue. A PNG is lossless, so only decoders' rounding is allowed; a JPEG is
  // compressed again when it is stamped, so its noise is allowed, and a change smaller than that noise is not found.
  const LOSSLESS_LIMIT = 3, LOSSY_LIMIT = 9;
  function pictureDiff(a, b, w, h, masks, lossy) {
    const B = 8, circles = masks.filter(m => m.r !== undefined), boxes = masks.filter(m => m.r === undefined);
    const masked = (x, y) => circles.some(m => (x - m.cx) * (x - m.cx) + (y - m.cy) * (y - m.cy) <= m.r * m.r)
      || boxes.some(m => x >= m.x0 && x <= m.x1 && y >= m.y0 && y <= m.y1);
    let worst = 0, at = null, blocks = 0, px = 0;
    for (let by = 0; by < h; by += B) for (let bx = 0; bx < w; bx += B) {
      let s = 0, k = 0;
      for (let y = by; y < Math.min(h, by + B); y++) for (let x = bx; x < Math.min(w, bx + B); x++) {
        if (masked(x, y)) continue;
        const i = (y * w + x) * 4; s += Math.abs(a[i] - b[i]) + Math.abs(a[i + 1] - b[i + 1]) + Math.abs(a[i + 2] - b[i + 2]); k++;
      }
      if (k < 16) continue;                               // a block mostly under the seal is not judged
      blocks++; px += k;
      const mean = s / (3 * k); if (mean > worst) { worst = mean; at = [bx, by]; }
    }
    const limit = lossy ? LOSSY_LIMIT : LOSSLESS_LIMIT;
    return { ok: worst <= limit, worst: Math.round(worst * 10) / 10, limit, at, blocks, share: px / (w * h) };
  }

  // the files a PDF viewer lists as attached: the EmbeddedFiles name tree, and files associated with the document
  // or its first page (/AF); each file's every stream (/F, /UF and the rest), so a second copy under another key shows
  function attachedFiles(L, doc) {
    const ctx = doc.context, n = s => L.PDFName.of(s), out = [], seen = new Set(), specs = new Set();
    const spec = (fs, fallback) => {
      const key = fs instanceof L.PDFRef ? fs.tag : fs;
      if (specs.has(key)) return;                         // the same file, listed in the name tree and as an associated file
      specs.add(key);
      fs = ctx.lookup(fs);
      if (!(fs instanceof L.PDFDict)) { out.push({ name: fallback || "(unnamed)", bytes: null }); return; }
      let name = fallback || "(unnamed)";
      for (const k of ["UF", "F"]) { const v = ctx.lookup(fs.get(n(k))); if (v && v.decodeText) { name = v.decodeText(); break; } }
      const ef = ctx.lookup(fs.get(n("EF")));
      if (!(ef instanceof L.PDFDict)) { out.push({ name, bytes: null }); return; }
      const got = [];
      for (const [, v] of ef.entries()) {
        const st = ctx.lookup(v); let bytes = null;
        if (st instanceof L.PDFStream) try { bytes = L.decodePDFRawStream(st).decode(); } catch (e) {}
        if (!got.some(g => g && bytes && bytesEq(g, bytes))) { got.push(bytes); out.push({ name, bytes }); }
      }
    };
    const walk = (node, depth) => {
      node = ctx.lookup(node);
      if (!(node instanceof L.PDFDict) || depth > 32 || seen.has(node)) return; seen.add(node);
      const arr = ctx.lookup(node.get(n("Names")));
      if (arr instanceof L.PDFArray) for (let i = 0; i + 1 < arr.size(); i += 2) {
        const key = ctx.lookup(arr.get(i)); spec(arr.get(i + 1), key && key.decodeText ? key.decodeText() : null);
      }
      const kids = ctx.lookup(node.get(n("Kids")));
      if (kids instanceof L.PDFArray) for (const k of kids.asArray()) walk(k, depth + 1);
    };
    const names = ctx.lookup(doc.catalog.get(n("Names")));
    if (names instanceof L.PDFDict) walk(names.get(n("EmbeddedFiles")), 0);
    const af = (d) => { const a = d ? ctx.lookup(d.get(n("AF"))) : null; if (a instanceof L.PDFArray) for (const f of a.asArray()) spec(f, null); };
    af(doc.catalog); const p1 = pagesOf(L, doc)[0]; if (p1) af(p1.node);
    return out;
  }

  function pagesOf(L, doc) {                            // the page tree, read as it is: no page is changed by reading it
    const out = [];
    doc.catalog.Pages().traverse((node, ref) => { if (node instanceof L.PDFPageLeaf) out.push({ node, ref }); });
    return out;
  }
  function info(L, doc) {
    const out = {}, ref = doc.context.trailerInfo.Info, d = ref ? doc.context.lookup(ref) : null;
    if (!(d instanceof L.PDFDict)) return out;
    for (const [k, v] of d.entries()) {
      const s = doc.context.lookup(v);
      if (s instanceof L.PDFString || s instanceof L.PDFHexString) out[k.decodeText()] = s.decodeText();
    }
    return out;
  }
  // what in the stamped PDF can change what is shown and is not the signed file's own
  function risky(L, S, O, cover, cmp) {
    const out = [], sc = S.catalog, oc = O ? O.catalog : null;
    const own = (k, sv) => !cover && oc && oc.get(L.PDFName.of(k)) !== undefined && cmp.eq(oc.get(L.PDFName.of(k)), sv);
    for (const k of Object.keys(RISKY)) {
      const sv = sc.get(L.PDFName.of(k));
      if (sv !== undefined && !own(k, sv)) out.push(RISKY[k]);
    }
    const js = d => { const n = d.get(L.PDFName.of("Names")); const t = n !== undefined ? d.context.lookup(n) : null;
      return t instanceof L.PDFDict ? t.get(L.PDFName.of("JavaScript")) : undefined; };
    const sj = js(sc), oj = oc ? js(oc) : undefined;
    if (sj !== undefined && (cover || oj === undefined || !cmp.eq(oj, sj))) out.push("scripts");
    return out;
  }
  function coverRisky(L, S, page) {                     // page 1, the stamp's own page: links only, no actions
    const ctx = S.context, n = s => L.PDFName.of(s), get = (d, k) => { const v = d.get(n(k)); return v === undefined ? undefined : ctx.lookup(v); };
    if (page.get(n("AA")) !== undefined) return true;
    const an = get(page, "Annots");
    if (an === undefined) return false;
    if (!(an instanceof L.PDFArray)) return true;
    for (const r of an.asArray()) {
      const a = ctx.lookup(r);
      if (!(a instanceof L.PDFDict) || a.get(n("AA")) !== undefined) return true;
      const st = get(a, "Subtype");
      if (!(st instanceof L.PDFName) || st.decodeText() !== "Link") return true;
      const act = get(a, "A");
      if (act === undefined) continue;
      const s = act instanceof L.PDFDict ? get(act, "S") : undefined;
      if (!(s instanceof L.PDFName) || !["URI", "GoTo"].includes(s.decodeText()) || act.get(n("Next")) !== undefined) return true;
    }
    return false;
  }

  // stamped: the stamped PDF's bytes; signed: the signed file's bytes (the attached file that matched the signature).
  // sealImage(stream): async, true if this picture (a pdf-lib image stream) is the seal; used for the seal on the page.
  // Returns { status: "match" | "differ" | "none", text, notes: [] }.
  async function check(stamped, signed, L, sealImage, opts = {}) {
    const r = await compare(stamped, signed, L, sealImage, opts);
    const how = r.status === "match" ? rewritten(stamped) : null;
    if (how) return { status: "none", text: "Not confirmed: this PDF was changed after it was made (it has " + how + "), so a PDF viewer may show "
      + "other pages than the ones compared here. Read the signed file itself.", notes: r.notes };
    return r;
  }
  async function compare(stamped, signed, L, sealImage, opts) {
    const none = text => ({ status: "none", text, notes: [] });
    if (!L) return none("Not checked: the PDF reader could not be loaded. Read the signed file, not the pages in this PDF.");
    let S, O;
    try { S = await L.PDFDocument.load(stamped, { updateMetadata: false, ignoreEncryption: true }); }
    catch (e) { return none("Not checked: this PDF could not be read. Read the signed file, not its pages."); }
    const inf = info(L, S), sp = pagesOf(L, S);
    const cover = /cover sheet/.test(inf.DigiHanFormat || "") || inf.DigiHanSealedFile !== undefined;
    const box = (inf.DigiHanSealBox || "").split(",").map(Number);
    if (!isPdf(signed) && cover && (isJpegB(signed) || isPngB(signed) || (opts.decodePicture && isPicture(signed)))) {   // release 0.7.12: a picture
      const bad = risky(L, S, null, true, comparer(L, S.context, S.context));
      if (sp.length >= 1 && coverRisky(L, S, sp[0].node)) bad.push("actions on its first page");
      const differ = text => ({ status: "differ", text: "No match: " + text + " Read the signed file, not the pages in this PDF.", notes: [] });
      if (bad.length) return differ("this PDF has " + bad.join(", ") + ", which the signed file does not have. They can change what is shown.");
      if (sp.length === 1) return none("Not compared: this PDF shows only the stamp's own page. Read the signed file itself.");
      if (sp.length !== 2) return differ("this PDF shows " + (sp.length - 1) + " pages after its first page; a picture is shown on one.");
      let r;
      try { r = await picturePage(L, S, sp, signed, opts.decodePicture); } catch (e) { r = null; }
      if (r === true) return { status: "match", text: "Match: page 2 shows the signed picture, unchanged, upright and whole. Page 1 is the stamp's own page: "
        + "its words are not part of the signature.", notes: [] };
      if (r === null) return none("Not compared: the signed picture could not be read here. Read the signed file itself.");
      return differ(r);
    }
    if (!isPdf(signed)) {
      if (cover && sp.length > 1) return none("Not compared: the signed file is not a PDF. " + (sp.length === 2 ? "Page 2 shows" : "Pages 2 to " + sp.length + " show")
        + " it redrawn for reading. Read the signed file itself.");
      return none("Not compared: the signed file is not a PDF. Read the signed file itself.");
    }
    const opened = await (typeof DHF !== "undefined" ? DHF : require("./pdfopen.js")).open(signed, L);     // release 0.12.0
    if (!opened.doc) return none("Not compared: the signed PDF " + (opened.state === "password" ? "needs a password to open" : "could not be read here")
      + (cover && sp.length > 1 ? ", so the pages shown in this PDF cannot be checked against it." : ".") + " Read the signed file itself.");
    O = opened.doc;
    const op = pagesOf(L, O), cmp = comparer(L, O.context, S.context), notes = [];
    const differ = text => ({ status: "differ", text: "No match: " + text + " Read the signed file, not the pages in this PDF.", notes });
    try {
      const bad = risky(L, S, O, cover, cmp);
      if (cover && O.catalog.get(L.PDFName.of("OCProperties")) !== undefined)
        notes.push("The signed file has layers that can show or hide parts of pages; this PDF may show them differently.");
      if (cover) {
        if (sp.length >= 1 && coverRisky(L, S, sp[0].node)) bad.push("actions on its first page");
        if (bad.length) return differ("this PDF has " + bad.join(", ") + ", which the signed file does not have. They can change what is shown.");
        if (sp.length === 1) return { status: "none", text: "Not compared: this PDF shows only the stamp's own page. Read the signed file itself.", notes };
        if (sp.length !== op.length + 1) return differ("this PDF shows " + (sp.length - 1) + " page(s) after its first page; the signed file has " + op.length + ".");
        for (let i = 0; i < op.length; i++)
          if (!cmp.eq(op[i].ref, sp[i + 1].ref)) return differ("page " + (i + 2) + " is not the signed file's page " + (i + 1) + ".");
        return { status: "match", text: "Match: " + range(2, sp.length) + " " + (sp.length === 2 ? "is the signed file's page" : "are the signed file's pages")
          + ", unchanged. Page 1 is the stamp's own page: its words are not part of the signature.", notes };
      }
      if (bad.length) return differ("this PDF has " + bad.join(", ") + ", which the signed file does not have. They can change what is shown.");
      const k = parseInt(inf.DigiHanSealPage || "1", 10) - 1;
      if (sp.length !== op.length) return differ("this PDF has " + sp.length + " page(s); the signed file has " + op.length + ".");
      if (!(k >= 0 && k < sp.length) || box.length < 3 || box.slice(0, 3).some(x => !isFinite(x))) return differ("the place of the seal is not recorded in this PDF.");
      for (let i = 0; i < op.length; i++) cmp.pairs.add(op[i].ref.tag + "|" + sp[i].ref.tag);   // a page named from another page is the same page
      let unread = false;
      for (let i = 0; i < op.length; i++) {
        const r = await pageEq(L, S, O, sp[i], op[i], i === k ? { box, sealImage } : null, cmp);
        if (r === false) return differ(i === k ? "page " + (i + 1) + " has more on it than the signed file's page and the seal."
          : "page " + (i + 1) + " is not the signed file's page " + (i + 1) + ".");
        if (r === "unread") unread = true;
      }
      if (unread) return { status: "none", text: "Not confirmed: the pages are the signed file's pages, but the picture in the seal's place on page " + (k + 1)
        + " could not be read as the seal. Read the signed file itself.", notes };
      return { status: "match", text: "Match: " + (sp.length === 1 ? "the page is the signed file's page" : "the pages are the signed file's pages")
        + ", unchanged, with the seal added on page " + (k + 1) + ".", notes };
    } catch (e) {
      return none(e.message === "too large" ? "Not compared: this PDF is too large to compare here. Read the signed file itself."
        : "Not compared: this PDF could not be compared (" + e.message + "). Read the signed file itself.");
    }
  }

  async function listAttached(L, bytes) {               // attachedFiles, from a PDF's bytes
    const doc = await L.PDFDocument.load(bytes, { updateMetadata: false, ignoreEncryption: true });
    return attachedFiles(L, doc);
  }
  return { check, tokens, drawing, comparer, rewritten, payloads, objects, pictureDiff, attachedFiles, listAttached, jpegOrientation, LOSSLESS_LIMIT, LOSSY_LIMIT };
})();
if (typeof module !== "undefined" && module.exports) module.exports = DHC;
