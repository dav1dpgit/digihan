"""Seals with a part missing (release 0.13.0): frames for the scanner's second reading (web/scanner/digihan.js
decodeDamaged). Each frame is a new seal with random data, one kind of damage in a random place, under one camera
condition of battery.py. Kinds of seal: round, square, a notary's (ridged edge), and registered (a notary's ring around it,
with the damage going through both rings). Kinds of damage, each over a share of the circle:
  blank    the ring did not print, or was scraped off     inked   covered in ink
  cut      the page is cut or torn off in a straight line, on a dark table
  thumb    covered by something skin-coloured             paper   covered by a slip of paper with printing on it
Usage (from tests/):  python make_damaged.py [--n 6] && node read_damaged.js"""
import argparse, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "python"))
import numpy as np
from multiprocessing import Pool
from PIL import Image, ImageDraw
import digihan as dh, notary
from battery import degrade

DPMM = 14.0
CONDS = [("8 px a dot, straight", 8, 0.0, 0, None, 0, 0, False), ("6 px a dot, tilt 10", 6, 0.0, 0, None, 0, 10, False),
         ("6 px a dot, tilt 20", 6, 0.0, 0, None, 0, 20, False), ("paper texture, tilt 15", 6, 0.0, 0, None, 0, 15, True),
         ("phone: blur, noise, tilt 8", 5, 0.7, 8, 70, 0, 8, True), ("poor: 4 px, blur, noise, tilt 15", 4, 1.0, 12, 55, 0, 15, True)]
KINDS = ["round", "square", "notary", "registered"]
DAMAGE = [("none", 0)] + [(d, f) for d in ("blank", "inked", "cut", "thumb", "paper") for f in (0.0625, 0.125, 0.1875)]


def payload(rng, reg=False):
    p = bytearray(rng.integers(0, 256, 78, dtype=np.uint8).tobytes())
    p[0] = 0x10 if reg else [0x10, 0x14, 0x15, 0x20, 0x24, 0x25][rng.integers(0, 6)]
    return bytes(p)


def seal(kind, pay, ring, rng):
    G = dh.Geometry(45, 5, 0.6, square=kind == "square")
    im = dh.render(G, dh.build_stream(pay, 45), DPMM, ["empty", "text", "dense"][rng.integers(0, 3)], cell="dot")
    if kind != "registered":
        if kind == "notary":
            S = im.width + int(2 * DPMM); big = Image.new("L", (S, S), 255); d = ImageDraw.Draw(big); c = S / 2
            d.polygon([(c + r * DPMM * np.cos(a), c + r * DPMM * np.sin(a)) for a, r in ((2 * np.pi * i / 480, 22.9 if i % 2 == 0 else 22.45) for i in range(480))], fill=0)
            e = 22.4 * DPMM; d.ellipse([c - e, c - e, c + e, c + e], fill=255); a = np.asarray(big).copy(); o = (S - im.width) // 2; sub = a[o:o + im.width, o:o + im.width]
            sub[:] = np.minimum(sub, np.asarray(im)); im = Image.fromarray(a)
        a = np.asarray(im).astype(np.float32); return Image.fromarray((91 + a / 255 * 164).astype(np.uint8)) if kind != "notary" else im
    R = notary.REG_GEOM; out = np.asarray(dh.render(R, dh.build_stream(ring, 45), DPMM, "empty", cell="dot")).copy().astype(np.uint8)
    out[out < 128] = 35; o = (out.shape[0] - im.width) // 2; sub = out[o:o + im.width, o:o + im.width]
    a = np.asarray(im); sub[:] = np.minimum(sub, np.where(a < 128, 91, 255)); return Image.fromarray(out)


def hurt(im, how, f, rng, d_mm):
    """im: the seal on white, straight; the share f of the circle is damaged, from inside the bridges to past the rim"""
    S = im.width; c = S / 2; yy, xx = np.mgrid[0:S, 0:S]; mid = rng.uniform(0, 360)
    ang = (np.degrees(np.arctan2(yy - c, xx - c)) - mid + 180) % 360 - 180; r = np.hypot(xx - c, yy - c) / DPMM
    a = np.asarray(im).copy()
    if how == "none": return Image.fromarray(a)
    if how == "cut":                                          # the chord that takes the share f of the rim
        x = (xx - c) * np.cos(np.radians(mid)) + (yy - c) * np.sin(np.radians(mid)); a[x > np.cos(np.pi * f) * d_mm / 2 * DPMM] = 60
        return Image.fromarray(a)
    wob = 4 * np.sin(np.arange(S) / 9.0)[yy] if how in ("blank", "inked") else 0        # an uneven edge
    m = (np.abs(ang + wob) <= 180 * f) & (r > 14.6) & (r < d_mm / 2 + 1.5)
    if how == "blank": a[m] = 252
    elif how == "inked": a[m] = 88
    elif how == "thumb":                                      # soft light across it, out past the seal
        m = (np.abs(ang) <= 180 * f) & (r > 14.6); a[m] = (165 + 25 * np.cos(np.radians(ang[m] / max(f, .01) / 2)) - (r[m] - 15)).clip(0, 255)
    elif how == "paper":
        lay = Image.new("L", (S, S), 250); d = ImageDraw.Draw(lay)
        for y in range(0, S, 46):
            x = int(rng.integers(0, 60))
            while x < S: w = int(rng.integers(14, 90)); d.rectangle([x, y, x + w, y + 20], fill=40); x += w + 18
        a[m] = np.asarray(lay)[m]
    return Image.fromarray(a)


def job(args):
    ki, di, ci, t = args; rng = np.random.default_rng([7, ki, di, ci, t]); kind = KINDS[ki]; how, f = DAMAGE[di]; name, ppm, blur, noise, jpeg, ig, tilt, pap = CONDS[ci]
    pay, ring = payload(rng), payload(rng, True); im = seal(kind, pay, ring, rng); d_mm = 58.2 if kind == "registered" else 45
    F = int(im.width / 0.72); fr = Image.new("L", (F, F), 255); fr.paste(im, ((F - im.width) // 2,) * 2)
    fr = hurt(fr, how, f, rng, d_mm); g = dh.Geometry(45, 5, 0.6)
    if kind == "registered": ppm = max(ppm, 5) * 1.15       # its dots are the same size: it is photographed a little closer
    out = degrade(fr, rng, ppm, g, DPMM, blur, noise, jpeg, True, ig, tilt, pap); a = np.asarray(out.convert("L"), np.uint8)
    k = int(a.shape[0] * 0.13); a = a[k:-k, k:-k] if how != "cut" else a[k:-k, k:-k]; a = np.ascontiguousarray(a)
    fn = os.path.join("frames", f"dam_{ki}_{di}_{ci}_{t}.gray"); a.tofile(fn)
    return {"kind": kind, "how": how, "f": f, "cond": name, "f_": fn, "w": int(a.shape[1]), "h": int(a.shape[0]), "payload": pay.hex(), "ring": ring.hex() if kind == "registered" else None}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--n", type=int, default=6); A = ap.parse_args(); os.makedirs("frames", exist_ok=True)
    jobs = [(k, d, c, t) for k in range(len(KINDS)) for d in range(len(DAMAGE)) for c in range(len(CONDS)) for t in range(A.n)]
    with Pool() as p: rows = p.map(job, jobs, chunksize=8)
    json.dump(rows, open(os.path.join("frames", "damaged.json"), "w")); print("frames", len(rows))
