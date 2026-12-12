"""DigiHan page check (release 0.7.11): the pages a stamped PDF shows, compared with the signed file inside it.

A stamped PDF shows pages, but only the file attached inside it is signed: anyone holding the stamped PDF can change
the pages it shows without touching the seal or the attached file. This compares the pages a stamped PDF shows with
the pages of the signed file, object by object (text, fonts, pictures, page size and crop, annotations).

Two layouts:
  cover page (the stamping page; sign_pdf.py for files with e-signatures): page 1 is the stamp's own page, and pages 2
    on are copies of the signed file's pages. Page 1's words are not part of the signature.
  seal on the page (sign_pdf.py): every page is the signed file's page, and one of them also carries the seal, drawn
    at the place the file records (DigiHanSealBox). The seal is the only thing allowed to be added.
Anything that can change what is shown and that the signed file does not have (scripts, an action on opening, form
fields, layers, a file list shown instead of the pages) is a difference too.

The same rules as web/scanner/pagecheck.js. check() returns {"status": "match" | "differ" | "none", "text", "notes"}.
"""
import io, math, re

from pypdf import PdfReader
from pypdf.generic import (ArrayObject, BooleanObject, ByteStringObject, DictionaryObject, FloatObject,
                           IndirectObject, NameObject, NullObject, NumberObject, StreamObject, TextStringObject)

INHERIT = ["/Resources", "/MediaBox", "/CropBox", "/Rotate"]
STREAM_KEYS = {"/Length", "/Filter", "/DecodeParms", "/DL"}
MAX = 400000
MM = 72 / 25.4
WS = b"\x00\t\n\x0c\r "
DELIM = b"()<>[]{}/%"
RISKY = {"/OpenAction": "an action when the PDF opens", "/AA": "actions", "/AcroForm": "form fields",
         "/OCProperties": "layers that can show or hide parts of pages", "/Collection": "a file list shown instead of the pages"}


class TooLarge(Exception):
    pass


def _resolve(x):
    return x.get_object() if isinstance(x, IndirectObject) else x


def _key(x):
    return (id(x.pdf), x.idnum, x.generation)


def _num(x):
    return float(x)


def _near(a, b):
    return abs(a - b) <= 1e-6 * max(1.0, abs(a), abs(b))


def _str_bytes(x):
    if isinstance(x, ByteStringObject):
        return bytes(x)
    if isinstance(x, TextStringObject):
        return x.get_original_bytes()
    return None


def _is_page(d):
    return isinstance(d, DictionaryObject) and not isinstance(d, StreamObject) and d.get("/Type") == "/Page"


def page_entries(p):
    """A page as a viewer sees it: its own entries and the ones it inherits from the page tree, without /Parent."""
    m = {k: v for k, v in p.items() if k != "/Parent"}
    for k in INHERIT:
        if k in m:
            continue
        node = _resolve(p.get("/Parent"))
        seen = 0
        while isinstance(node, DictionaryObject) and seen < 64:
            if k in node:
                m[k] = node[k]
                break
            node = _resolve(node.get("/Parent"))
            seen += 1
    return m


class Comparer:
    def __init__(self):
        self.pairs = set()
        self.n = 0

    def maps_eq(self, ma, mb):
        if set(ma) != set(mb):
            return False
        return all(self.eq(ma[k], mb[k]) for k in ma)

    def stream_eq(self, a, b):
        if not (isinstance(a, StreamObject) and isinstance(b, StreamObject)):
            return False
        if not self.maps_eq({k: v for k, v in a.items() if k not in STREAM_KEYS}, {k: v for k, v in b.items() if k not in STREAM_KEYS}):
            return False
        ra, rb = getattr(a, "_data", None), getattr(b, "_data", None)
        if ra is not None and ra == rb and self.opt_eq(a.get("/Filter"), b.get("/Filter")) and self.opt_eq(a.get("/DecodeParms"), b.get("/DecodeParms")):
            return True
        try:
            return a.get_data() == b.get_data()
        except Exception:
            return False

    def opt_eq(self, a, b):
        return (a is None and b is None) or (a is not None and b is not None and self.eq(a, b))

    def eq(self, a, b):
        self.n += 1
        if self.n > MAX:
            raise TooLarge()
        if isinstance(a, IndirectObject) and isinstance(b, IndirectObject):
            k = (_key(a), _key(b))
            if k in self.pairs:
                return True
            self.pairs.add(k)
        a, b = _resolve(a), _resolve(b)
        if a is None or b is None:
            return a is b
        if _is_page(a) or _is_page(b):
            return _is_page(a) and _is_page(b) and self.maps_eq(page_entries(a), page_entries(b))
        if isinstance(a, StreamObject) or isinstance(b, StreamObject):
            return self.stream_eq(a, b)
        if isinstance(a, DictionaryObject):
            return isinstance(b, DictionaryObject) and self.maps_eq(dict(a.items()), dict(b.items()))
        if isinstance(a, ArrayObject):
            return isinstance(b, ArrayObject) and len(a) == len(b) and all(self.eq(x, y) for x, y in zip(a, b))
        if isinstance(a, NameObject):
            return isinstance(b, NameObject) and str(a) == str(b)
        if isinstance(a, BooleanObject):
            return isinstance(b, BooleanObject) and bool(a.value) == bool(b.value)
        if isinstance(a, (NumberObject, FloatObject)):
            return isinstance(b, (NumberObject, FloatObject)) and not isinstance(b, BooleanObject) and _near(_num(a), _num(b))
        sa, sb = _str_bytes(a), _str_bytes(b)
        if sa is not None or sb is not None:
            return sa is not None and sb is not None and sa == sb
        if isinstance(a, NullObject):
            return isinstance(b, NullObject)
        return type(a) is type(b) and a == b


# ---- the seal drawing on a page (seal on the page layout): numbers, names and operators only ----
def tokens(b):
    out, i = [], 0
    while i < len(b):
        c = b[i:i + 1]
        if c in WS:
            i += 1
            continue
        if c == b"%":
            while i < len(b) and b[i:i + 1] not in (b"\n", b"\r"):
                i += 1
            continue
        j = i + 1
        if c == b"/":
            while j < len(b) and b[j:j + 1] not in WS and b[j:j + 1] not in DELIM:
                j += 1
            nm = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]), b[i + 1:j]).decode("latin1")
            out.append(("name", nm))
            i = j
            continue
        if c in DELIM:
            return None
        while j < len(b) and b[j:j + 1] not in WS and b[j:j + 1] not in DELIM:
            j += 1
        t = b[i:j].decode("latin1")
        i = j
        out.append(("num", float(t)) if re.fullmatch(r"[+-]?(\d+\.?\d*|\.\d+)", t) else ("op", t))
    return out


OPS = {"q": "", "Q": "", "cm": "nnnnnn", "re": "nnnn", "W": "", "W*": "", "n": "", "BT": "", "ET": "", "Tf": "an", "TL": "n", "Do": "a"}


def _mul(m, t):
    return [m[0] * t[0] + m[1] * t[2], m[0] * t[1] + m[1] * t[3], m[2] * t[0] + m[3] * t[2], m[2] * t[1] + m[3] * t[3],
            m[4] * t[0] + m[5] * t[2] + t[4], m[4] * t[1] + m[5] * t[3] + t[5]]


def drawing(tk):
    """The pictures the drawing places, each with its matrix; None if the drawing does anything else."""
    if tk is None:
        return None
    m, args, text, stack, draws = [1, 0, 0, 1, 0, 0], [], False, [], []
    for kind, v in tk:
        if kind != "op":
            args.append((kind, v))
            continue
        want = OPS.get(v)
        if want is None or len(args) != len(want) or any((w == "n") != (a[0] == "num") for w, a in zip(want, args)):
            return None
        if v == "q":
            stack.append(m)
        elif v == "Q":
            if not stack:
                return None
            m = stack.pop()
        elif v == "cm":
            m = _mul([a[1] for a in args], m)
        elif v == "BT":
            if text:
                return None
            text = True
        elif v == "ET":
            if not text:
                return None
            text = False
        elif v == "Do":
            draws.append((args[0][1], m))
        args = []
    return None if args or stack or text else draws


def contents_of(page):
    c = _resolve(page.get("/Contents"))
    if c is None:
        return []
    items = [_resolve(x) for x in c] if isinstance(c, ArrayObject) else [c]
    return [s.get_data() for s in items]


def _join(parts, always):
    out = b""
    for s in parts:
        out += s
        if always or not s or s[-1:] != b"\n":
            out += b"\n"
    return out


def _trim(b):
    return b.strip(WS)


def _is_image(v):
    p = _resolve(v)
    return p if isinstance(p, StreamObject) and p.get("/Subtype") == "/Image" else None


def page_eq(sp, op, seal, cmp):
    """A page of the seal on the page layout. Returns True, False or "unread"."""
    se, oe = page_entries(sp), page_entries(op)
    for k in set(se) | set(oe):
        if k in ("/Contents", "/Resources"):
            continue
        if k not in se or k not in oe or not cmp.eq(oe[k], se[k]):
            return False
    oc = contents_of(op)
    drawn = None
    if seal is None:
        a, b = oe.get("/Contents"), se.get("/Contents")
        if (a is None) != (b is None) or (a is not None and not cmp.eq(a, b)):
            return False
    else:
        sc = contents_of(sp)
        if oc:
            if len(sc) != 2:
                return False
            w = _trim(sc[0])
            if len(w) < 3 or w[:1] != b"q" or w[1:2] not in WS or w[-1:] != b"Q" or w[-2:-1] not in WS:
                return False
            mid = _trim(w[2:-1])
            if mid != _trim(_join(oc, False)) and mid != _trim(_join(oc, True)):
                return False
            draw = sc[1]
        else:
            if len(sc) != 1:
                return False
            draw = sc[0]
        draws = drawing(tokens(draw))
        if not draws or len(draws) != 1:
            return False
        v = [float(_resolve(x)) for x in _resolve(se["/MediaBox"])]
        x, y, size = seal["box"][:3]
        name, m = draws[0]
        H = v[3] - v[1]
        ex, ey, es = v[0] + x * MM, v[1] + H - (y + size) * MM, size * MM
        if abs(m[1]) > 1e-3 or abs(m[2]) > 1e-3 or abs(m[0] - es) > 1 or abs(m[3] - es) > 1 or abs(m[4] - ex) > 1.5 or abs(m[5] - ey) > 1.5:
            return False
        drawn = name
    a, b = oe.get("/Resources"), se.get("/Resources")
    if a is None and b is None:
        return drawn is None
    sr, orr = _resolve(b), _resolve(a)
    if not isinstance(sr, DictionaryObject) or (orr is not None and not isinstance(orr, DictionaryObject)):
        return False
    own = _join(oc, True).decode("latin1")
    named = lambda n: re.search("/" + re.escape(n) + r"(?![^\s()<>\[\]{}/%])", own) is not None
    unread, found = False, drawn is None
    for cat in set(sr.keys()) | set(orr.keys() if orr is not None else []):
        if cat == "/ProcSet":
            continue
        sv, ov = sr.get(cat), (orr.get(cat) if orr is not None else None)
        if sv is None:
            return False
        sd, od = _resolve(sv), (_resolve(ov) if ov is not None else None)
        if not isinstance(sd, DictionaryObject) or isinstance(sd, StreamObject):
            if ov is None or not cmp.eq(ov, sv):
                return False
            continue
        if od is not None and not isinstance(od, DictionaryObject):
            return False
        om = dict(od.items()) if od is not None else {}
        for k, val in om.items():
            if k not in sd or not cmp.eq(val, sd[k]):
                return False
        for k, val in sd.items():
            if k in om:
                continue
            if cat == "/XObject" and k[1:] == drawn:
                pic = _is_image(val)
                if pic is None:
                    return False
                r = seal["seal_image"](pic) if seal.get("seal_image") else None
                if r is False:
                    return False
                if r is not True:
                    unread = True
                found = True
                continue
            if named(k[1:]) or not (cat == "/Font" or (cat == "/XObject" and _is_image(val) is not None)):
                return False
    return False if not found else ("unread" if unread else True)


def _risky(S, O, cover, cmp):
    out, sc, oc = [], S.trailer["/Root"].get_object(), O.trailer["/Root"].get_object()
    for k, words in RISKY.items():
        sv = sc.get(k)
        if sv is not None and not (not cover and oc.get(k) is not None and cmp.eq(oc.get(k), sv)):
            out.append(words)
    js = lambda d: (_resolve(d.get("/Names")) or {}).get("/JavaScript") if isinstance(_resolve(d.get("/Names")), DictionaryObject) else None
    sj, oj = js(sc), js(oc)
    if sj is not None and (cover or oj is None or not cmp.eq(oj, sj)):
        out.append("scripts")
    return out


def _cover_risky(page):
    if page.get("/AA") is not None:
        return True
    an = _resolve(page.get("/Annots"))
    if an is None:
        return False
    if not isinstance(an, ArrayObject):
        return True
    for r in an:
        a = _resolve(r)
        if not isinstance(a, DictionaryObject) or a.get("/AA") is not None or a.get("/Subtype") != "/Link":
            return True
        act = _resolve(a.get("/A"))
        if act is None:
            continue
        if not isinstance(act, DictionaryObject) or act.get("/S") not in ("/URI", "/GoTo") or act.get("/Next") is not None:
            return True
    return False


def rewritten(b):
    """A part written twice, or an object stream: the PDF was changed after it was made (see pagecheck.js)."""
    t, seen, pos = b.decode("latin1"), set(), 0
    rx = re.compile(r"(\d+)\s+(\d+)\s+obj\b")
    while True:
        m = rx.search(t, pos)
        if not m:
            return None
        if m.group(1) in seen:
            return "a part written twice"
        seen.add(m.group(1))
        end = t.find("endobj", m.start())
        sm = re.compile(r">>\s*stream\r?\n").search(t, m.start())
        in_obj = sm is not None and (end < 0 or sm.start() < end)
        d = t[m.start():(sm.start() if in_obj else (end if end >= 0 else len(t)))]
        if re.search(r"/Type\s*/ObjStm\b", d):
            return "an object stream"
        pos = m.end()
        if in_obj:
            s0 = sm.end()
            lm = re.search(r"/Length\s+(\d+)(?!\s+\d+\s+R)", d)
            e = s0 + int(lm.group(1)) if lm else t.find("endstream", s0)
            pos = max(pos, len(t) if e < 0 else e)
        elif end >= 0:
            pos = max(pos, end)


def _info(S):
    try:
        d = S.trailer.get("/Info")
        d = _resolve(d) if d is not None else None
    except Exception:
        d = None
    out = {}
    if isinstance(d, DictionaryObject):
        for k, v in d.items():
            v = _resolve(v)
            s = _str_bytes(v)
            if s is not None:
                out[k[1:]] = str(v)
    return out


def _range(a, b):
    return f"page {a}" if a == b else f"pages {a} to {b}"


def _compare(stamped, signed, seal_image):
    none = lambda text, notes=None: {"status": "none", "text": text, "notes": notes or []}
    try:
        S = PdfReader(io.BytesIO(stamped), strict=False)
        sp = list(S.pages)
    except Exception:
        return none("Not checked: this PDF could not be read. Read the signed file, not its pages.")
    inf = _info(S)
    cover = "cover sheet" in inf.get("DigiHanFormat", "") or "DigiHanSealedFile" in inf
    try:
        box = [float(x) for x in inf.get("DigiHanSealBox", "").split(",")]
    except ValueError:
        box = []
    if b"%PDF-" not in signed[:1024]:
        if cover and len(sp) > 1:
            return none("Not compared: the signed file is not a PDF. " + ("Page 2 shows" if len(sp) == 2 else f"Pages 2 to {len(sp)} show")
                        + " it redrawn for reading. Read the signed file itself.")
        return none("Not compared: the signed file is not a PDF. Read the signed file itself.")
    try:
        O = PdfReader(io.BytesIO(signed), strict=False)
        if O.is_encrypted:
            return none("Not compared: the signed PDF is password-protected, so its pages are not shown in this PDF. Read the signed file itself.")
        op = list(O.pages)
    except Exception:
        return none("Not compared: the signed PDF could not be read here. Read the signed file itself.")
    cmp, notes = Comparer(), []
    differ = lambda text: {"status": "differ", "text": "No match: " + text + " Read the signed file, not the pages in this PDF.", "notes": notes}
    try:
        bad = _risky(S, O, cover, cmp)
        if cover and O.trailer["/Root"].get_object().get("/OCProperties") is not None:
            notes.append("The signed file has layers that can show or hide parts of pages; this PDF may show them differently.")
        if cover:
            if sp and _cover_risky(sp[0]):
                bad.append("actions on its first page")
            if bad:
                return differ("this PDF has " + ", ".join(bad) + ", which the signed file does not have. They can change what is shown.")
            if len(sp) == 1:
                return none("Not compared: this PDF shows only the stamp's own page. Read the signed file itself.", notes)
            if len(sp) != len(op) + 1:
                return differ(f"this PDF shows {len(sp) - 1} page(s) after its first page; the signed file has {len(op)}.")
            for i in range(len(op)):
                if not cmp.maps_eq(page_entries(op[i]), page_entries(sp[i + 1])):
                    return differ(f"page {i + 2} is not the signed file's page {i + 1}.")
            return {"status": "match", "text": "Match: " + _range(2, len(sp)) + (" is the signed file's page" if len(sp) == 2 else " are the signed file's pages")
                    + ", unchanged. Page 1 is the stamp's own page: its words are not part of the signature.", "notes": notes}
        if bad:
            return differ("this PDF has " + ", ".join(bad) + ", which the signed file does not have. They can change what is shown.")
        k = int(inf.get("DigiHanSealPage", "1") or 1) - 1
        if len(sp) != len(op):
            return differ(f"this PDF has {len(sp)} page(s); the signed file has {len(op)}.")
        if not (0 <= k < len(sp)) or len(box) < 3 or not all(math.isfinite(x) for x in box[:3]):
            return differ("the place of the seal is not recorded in this PDF.")
        for i in range(len(op)):
            if op[i].indirect_reference is not None and sp[i].indirect_reference is not None:
                cmp.pairs.add((_key(op[i].indirect_reference), _key(sp[i].indirect_reference)))
        unread = False
        for i in range(len(op)):
            r = page_eq(sp[i], op[i], {"box": box, "seal_image": seal_image} if i == k else None, cmp)
            if r is False:
                return differ(f"page {i + 1} has more on it than the signed file's page and the seal." if i == k
                              else f"page {i + 1} is not the signed file's page {i + 1}.")
            if r == "unread":
                unread = True
        if unread:
            return none(f"Not confirmed: the pages are the signed file's pages, but the picture in the seal's place on page {k + 1} "
                        "could not be read as the seal. Read the signed file itself.", notes)
        return {"status": "match", "text": "Match: " + ("the page is the signed file's page" if len(sp) == 1 else "the pages are the signed file's pages")
                + f", unchanged, with the seal added on page {k + 1}.", "notes": notes}
    except TooLarge:
        return none("Not compared: this PDF is too large to compare here. Read the signed file itself.", notes)
    except Exception as e:
        return none(f"Not compared: this PDF could not be compared ({type(e).__name__}). Read the signed file itself.", notes)


def check(stamped, signed, seal_image=None):
    """stamped: the stamped PDF's bytes; signed: the signed file's bytes. seal_image(pic) -> True, False or None
    (a pypdf image stream: is it the seal?), used for the seal on the page."""
    r = _compare(stamped, signed, seal_image)
    how = rewritten(stamped) if r["status"] == "match" else None
    if how:
        return {"status": "none", "text": f"Not confirmed: this PDF was changed after it was made (it has {how}), so a PDF viewer may show "
                "other pages than the ones compared here. Read the signed file itself.", "notes": r["notes"]}
    return r
