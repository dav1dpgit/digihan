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
// Needs pdf-lib (PDFLib), passed in. Runs in browsers and in Node.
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
  function parts(t, visit) {
    const re = /(\d+)\s+(\d+)\s+obj\b/g; let m;
    while ((m = re.exec(t))) {
      const end = t.indexOf("endobj", m.index), sre = />>\s*stream\r?\n/g; sre.lastIndex = m.index;
      const sm = sre.exec(t), isStream = !!sm && (end < 0 || sm.index < end);
      const dict = t.slice(m.index, isStream ? sm.index + 2 : end < 0 ? t.length : end);
      if (visit(m[1], dict) === false) return;
      if (isStream) {
        const s0 = sm.index + sm[0].length, lm = dict.match(/\/Length\s+(\d+)(?!\s+\d+\s+R)/);
        const e = lm ? s0 + parseInt(lm[1], 10) : t.indexOf("endstream", s0);
        re.lastIndex = Math.max(re.lastIndex, e < 0 ? t.length : e);
      } else if (end >= 0) re.lastIndex = Math.max(re.lastIndex, end);
    }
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
  function payloads(b) {
    const out = [];
    parts(td.decode(b), (num, dict) => {
      const re = /\/DigiHanPayload\s*(?:\(([0-9a-fA-F]{156})\)|<([0-9a-fA-F\s]+)>)/g; let m;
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
    const out = [], sc = S.catalog, oc = O.catalog;
    const own = (k, sv) => !cover && oc.get(L.PDFName.of(k)) !== undefined && cmp.eq(oc.get(L.PDFName.of(k)), sv);
    for (const k of Object.keys(RISKY)) {
      const sv = sc.get(L.PDFName.of(k));
      if (sv !== undefined && !own(k, sv)) out.push(RISKY[k]);
    }
    const js = d => { const n = d.get(L.PDFName.of("Names")); const t = n !== undefined ? d.context.lookup(n) : null;
      return t instanceof L.PDFDict ? t.get(L.PDFName.of("JavaScript")) : undefined; };
    const sj = js(sc), oj = js(oc);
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
  async function check(stamped, signed, L, sealImage) {
    const r = await compare(stamped, signed, L, sealImage);
    const how = r.status === "match" ? rewritten(stamped) : null;
    if (how) return { status: "none", text: "Not confirmed: this PDF was changed after it was made (it has " + how + "), so a PDF viewer may show "
      + "other pages than the ones compared here. Read the signed file itself.", notes: r.notes };
    return r;
  }
  async function compare(stamped, signed, L, sealImage) {
    const none = text => ({ status: "none", text, notes: [] });
    if (!L) return none("Not checked: the PDF reader could not be loaded. Read the signed file, not the pages in this PDF.");
    let S, O;
    try { S = await L.PDFDocument.load(stamped, { updateMetadata: false, ignoreEncryption: true }); }
    catch (e) { return none("Not checked: this PDF could not be read. Read the signed file, not its pages."); }
    const inf = info(L, S), sp = pagesOf(L, S);
    const cover = /cover sheet/.test(inf.DigiHanFormat || "") || inf.DigiHanSealedFile !== undefined;
    const box = (inf.DigiHanSealBox || "").split(",").map(Number);
    if (!isPdf(signed)) {
      if (cover && sp.length > 1) return none("Not compared: the signed file is not a PDF. " + (sp.length === 2 ? "Page 2 shows" : "Pages 2 to " + sp.length + " show")
        + " it redrawn for reading. Read the signed file itself.");
      return none("Not compared: the signed file is not a PDF. Read the signed file itself.");
    }
    try { O = await L.PDFDocument.load(signed, { updateMetadata: false, ignoreEncryption: true }); }
    catch (e) { return none("Not compared: the signed PDF could not be read here. Read the signed file itself."); }
    if (O.isEncrypted) return none("Not compared: the signed PDF is password-protected, so its pages are not shown in this PDF. Read the signed file itself.");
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

  return { check, tokens, drawing, comparer, rewritten, payloads };
})();
if (typeof module !== "undefined" && module.exports) module.exports = DHC;
