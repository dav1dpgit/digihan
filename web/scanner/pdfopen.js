// DigiHan: opening a PDF to copy or compare its pages (release 0.12.0).
//
// Some PDFs open without a password but carry limits on printing or copying: they are encrypted with an empty
// password. pdf-lib 1.17 cannot read those, so until release 0.12.0 the stamping page made a stamped PDF with only
// its cover page. Here such a PDF is opened with its empty password by a second library (@cantoo/pdf-lib, MIT,
// vendor/pdf-lib-open.min.js; fetched only when one is met) and handed on as an ordinary PDF. This is for the pages
// shown only: the file that is signed and attached is always the original, byte for byte. A PDF that asks for a
// password to open is not opened.
//
// open(bytes, PDFLib) -> { state, doc, limited }
//   state: "open"      doc is the pdf-lib document; limited is true when it carried limits (an empty password)
//          "password"  it asks for a password to open
//          "unread"    it could not be read
//          "not-pdf"
"use strict";
const DHF = (() => {
  const td = new TextDecoder("latin1");
  // readers accept a few bytes before the header (some mail and scanning programs add them)
  const isPdf = b => td.decode(b.subarray(0, 1024)).indexOf("%PDF-") >= 0;
  let opener = null;
  function library() {
    if (opener) return opener;
    if (typeof document === "undefined") return opener = Promise.resolve(require("../sealer/vendor/pdf-lib-open.min.js"));
    return opener = new Promise((res, rej) => {
      // both libraries name themselves PDFLib: the first one is put back as soon as the second has loaded
      const s = document.createElement("script"), first = window.PDFLib;
      s.src = "vendor/pdf-lib-open.min.js";
      s.onload = () => { const second = window.PDFLib; window.PDFLib = first; second && second !== first ? res(second) : rej(new Error("not loaded")); };
      s.onerror = () => { opener = null; rej(new Error("The part that opens this kind of PDF could not be loaded. Check the connection and try again.")); };
      document.head.appendChild(s);
    });
  }
  const bytesOf = o => { const b = new Uint8Array(o.sizeInBytes()); o.copyBytesInto(b, 0); return b; };
  const usable = doc => { try { return doc.getPages().length > 0; } catch (e) { return false; } };
  async function open(bytes, L) {
    const no = (state, why) => ({ state, doc: null, limited: false, ...(why ? { why } : {}) });
    if (!isPdf(bytes)) return no("not-pdf");
    // pdf-lib does not notice the encryption of some files (those saved for fast web view) and would copy pages of
    // unreadable data, so the mark is looked for here; a file without it is read as before
    const marked = /\/Encrypt\s*(?:\d+\s+\d+\s+R|<<)/.test(td.decode(bytes));
    if (!marked) try { const doc = await L.PDFDocument.load(bytes, { updateMetadata: false }); if (usable(doc)) return { state: "open", doc, limited: false }; } catch (e) {}
    let P; try { P = await library(); } catch (e) { return no("unread", e.message); }
    try {
      // a mark can also belong to a PDF attached inside this one: then this one is not encrypted
      const limited = (await P.PDFDocument.load(bytes, { ignoreEncryption: true, updateMetadata: false })).isEncrypted;
      const d = await P.PDFDocument.load(bytes, { ...(limited ? { password: "" } : {}), updateMetadata: false });
      if (limited) {
        // Everything is decrypted now, so nothing may still say it is encrypted. The library also "decrypts" the file's
        // cross-reference streams, which never are encrypted, and keeps them as objects it could not read, each with
        // the encryption mark in it; and it keeps the object streams it has already unpacked. Neither is needed:
        // saving writes a new cross-reference table.
        d.context.trailerInfo.Encrypt = undefined;
        const T = P.PDFName.of("Type");
        for (const [ref, o] of d.context.enumerateIndirectObjects()) {
          const type = o instanceof P.PDFStream ? String(o.dict.get(T)) : "";
          if (type === "/XRef" || type === "/ObjStm" || (o instanceof P.PDFInvalidObject && /\/Type\s*\/XRef\b/.test(td.decode(bytesOf(o))))) d.context.delete(ref);
        }
      }
      const plain = await d.save({ useObjectStreams: false, addDefaultPage: false, updateFieldAppearances: false });
      const doc = await L.PDFDocument.load(plain, { updateMetadata: false });
      return usable(doc) ? { state: "open", doc, limited } : no("unread");
    } catch (e) { return no(/password/i.test(e.message || "") ? "password" : "unread"); }
  }
  return { isPdf, open };
})();
if (typeof module !== "undefined" && module.exports) module.exports = DHF;
