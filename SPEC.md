# DigiHan seal format, v0.5

Status: **frozen**. Payload versions 1 and 2. v0.5 adds payload version 2, the **stamp event** (section
6.2): the same ring, with the signature made over a Nostr event, so any Nostr signer app can make it.
Every v0.4 seal is a valid v0.5 seal. v0.4 added time proofs (section 11) to v0.3. Section 13 (2026-11-25) adds optional
public records and public copies; section 14 (2026-11-26) says how a reader shows who signed, with an optional name
confirmed by the signer's own domain. Sections 15 to 17 (releases 0.8.0 to 0.11.0) add registered seals, notarized
documents, cancellations and replacements. None of these changes anything in the ring. This document is placed in the public domain (CC0 1.0);
anyone may implement it without asking. The reference code in this repository is Apache-2.0.

A DigiHan seal is a round (or square) printed or on-screen mark. Its outer ring of dots carries a
BIP340 Schnorr signature over the SHA-256 of an exact document, a timestamp and, optionally, the hash
of the seal's center artwork. Anyone with a camera and the signer's public key can check it. The
center artwork is free: drawn, lettered or computer-made. Only the ring follows this format.

Keywords MUST, SHOULD and MAY are used as in RFC 2119.

## 1. What a valid seal proves

A seal that verifies proves three things:

1. the holder of the private key of the public key with the stated fingerprint signed it;
2. the document's bytes are exactly the bytes that were signed (one changed byte fails);
3. the time in the seal cannot be changed afterward.

It does **not** prove who holds the private key. A public key found inside a stamped file, on relays or in a
public record was put there by whoever made the seal: anyone can make a seal with the same artwork and a key pair of
their own. Section 14 says what a reader may show as the signer. On its own the time
is the signer's statement. Two time proofs (section 11) prove a window instead: an **anchored** seal was
made no earlier than a given Bitcoin block, and an **OpenTimestamps proof** shows it existed no later
than a given block.

## 2. Geometry

One size is defined: 45 mm diameter, 5 data tracks, 0.6 mm modules. All radii in millimetres from the center.

| Element | Inner radius | Outer radius | Notes |
|---|---|---|---|
| Center artwork | 0 | 15.35 | free zone; MUST stay inside 15.35 |
| Guard band | 15.35 | 16.55 | 1.2 mm (2 modules); only the 8 bridges cross it |
| Locator ring | 16.55 | 17.25 | solid |
| Inner quiet gap | 17.25 | 17.65 | empty |
| Data band | 17.65 | 21.10 | 5 tracks, each 0.69 mm (1.15 modules) tall |
| Outer quiet gap | 21.10 | 21.60 | empty |
| Rim | 21.60 | 22.50 | solid |

Track `t` (0 = innermost) is centred at `r_t = 17.65 + (t + 0.5) × 0.69`:
17.995, 18.685, 19.375, 20.065, 20.755 mm. It holds `C_t = floor(2π r_t / 0.6)` cells:
**188, 195, 202, 210, 217** (1012 in all).

**Bridges (kissōtai).** Eight tabs join the center to the locator ring, from radius 15.15 to 16.85,
at 45° steps starting at 12 o'clock. The 12 o'clock bridge (the key bridge) is 1.6 mm wide; the
other seven are 0.8 mm. A bridge MAY be a rectangle or a triangle pointing in or out (triangle base
twice the rectangle width). The key bridge marks orientation; the sync word (section 3) remains the
authority, so a damaged bridge slows reading but does not prevent it.

**Square variant (organizational seals).** The same ring inside a square frame: 0.5 mm gap outside
the rim, then a 1.1 mm frame. Outside side 48.2 mm.

**Quiet zone.** At least 3 mm (5 modules) of clear paper or screen around the seal; 15 mm is recommended.

**Ink.** A dark cell is a 1, an empty cell is a 0. Ink colour is free if it contrasts with the paper
(vermillion is customary). A cell MAY be drawn as an arc segment or a dot; a dot has diameter about
0.52 mm and is centred on the cell's sample point.

## 3. Bit layout

Angles are measured on the seal as seen from the front, clockwise, from 12 o'clock.

Cell `i` of track `t` spans `[360°·i / C_t, 360°·(i + 0.86) / C_t)` from 12 o'clock; its **sample
point** is at `360°·(i + 0.43) / C_t` on radius `r_t`. Bit 0 is cell 0 of track 0, just clockwise of
the key bridge.

The 1012-bit stream is laid **track-major**: all of track 0 (cells 0 … 187), then track 1, and so on
out to track 4.

Stream = sync word (28 bits) ‖ Reed–Solomon codeword (123 bytes, most significant bit of each byte first).
28 + 8 × 123 = 1012 = ring capacity: every cell carries data.

* Sync word: `1110 0111 0110 1001 1100 0101 0111` (0xE769C57). Low cyclic autocorrelation, no run longer than 3.
* Reed–Solomon: RS(123, 78) over GF(2⁸), primitive polynomial 0x11D, generator α = 2, first consecutive
  root α⁰, 45 parity bytes appended to the 78 payload bytes (systematic). Corrects up to 22 byte errors.

A reader MAY tell the error correction which bytes are missing, because a part of the ring is blank, covered or torn
off: `w` wrong and `m` missing bytes are repaired while `2w + m` is at most 45. Such a reader SHOULD leave at least 8 of
the 45 unused (`2w + m` at most 37), so that data which is not a seal is not read as one. A part missing through all five
tracks takes 16 to 23 bytes when it is 1/8 of the ring. The part can hold the start mark, the key bridge and a piece of
the rim: the eight bridges are 45° apart, so those that are left give the start to one of eight places. A program that
draws seals SHOULD check its own drawing without this help.

## 4. Payload (78 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version (high 4 bits) and flags (low 4 bits) |
| 1 | 8 | key fingerprint = first 8 bytes of SHA-256(public key) |
| 9 | 5 | timestamp, Unix seconds, big-endian (signer-stated); for an anchored seal, a Bitcoin block height |
| 14 | 64 | BIP340 Schnorr signature |

## 5. Version and flags

* Version MUST be 1 or 2. A verifier MUST reject any other version. Version 1 signs the message of
  section 6.1; version 2 signs the stamp event of section 6.2. Both use the same fields and flags.
  A reader SHOULD treat a decoded payload of version 0 as no seal and keep looking: an all-zero codeword
  passes the Reed–Solomon check trivially, and an even, dark area can read as one.
* Flag bit 2 (value 4): the center artwork is committed (section 6).
* Flag bit 0 (value 1): the seal is **anchored** (section 11.1). The timestamp field holds a Bitcoin block
  height instead of a time.
* Bits 1 and 3 are reserved, MUST be 0, and a verifier MUST reject a seal with a reserved bit set.

## 6. Signed message

### 6.1 Payload version 1

```
doc_hash    = SHA-256(document bytes)                       32 bytes
center_hash = SHA-256(center artwork file bytes)            32 bytes, only if flag bit 2 is set
block_hash  = hash of the anchored block, display order     32 bytes, only if flag bit 0 is set
m = TaggedHash("DigiHan/v1", doc_hash ‖ timestamp(5) ‖ fingerprint(8) [‖ center_hash] [‖ block_hash])
signature = BIP340-Sign(secret key, m)
```

`TaggedHash(tag, x) = SHA-256(SHA-256(tag) ‖ SHA-256(tag) ‖ x)`, as defined in BIP340.

Because the timestamp and fingerprint are inside `m`, changing either breaks the signature, and the
same document stamped twice gives two different rings.

### 6.2 Payload version 2: the stamp event

The signature is a Nostr event signature (NIP-01) over a **stamp event** built from the same parts. A
Nostr signer (NIP-07 browser extension or in-app browser, NIP-46 remote signer, NIP-55 Android signer)
only signs whole events, never a bare 32-byte message; version 2 lets any of them stamp, and the signer
app shows the person what is being signed.

```
F  = the payload's 5-byte timestamp field (Unix seconds; for an anchored seal, the block height A)
T  = F, or for an anchored seal the time in block A's header (Unix seconds)
event = {
  "pubkey":     hex(public key),
  "created_at": T,
  "kind":       30078,
  "tags": [
    ["d", "digihan-stamp:" + hex(doc_hash) + ":" + dec(F)],
    ["x", hex(doc_hash)],
    ["f", hex(fingerprint)],
    ["center_hash", hex(center_hash)],              only if flag bit 2 is set
    ["block", dec(A), hex(block_hash)],             only if flag bit 0 is set
    ["alt", "DigiHan stamp: a seal on a document"]
  ],
  "content": "DigiHan stamp. Document SHA-256: " + hex(doc_hash) + "."
             + (" No earlier than Bitcoin block " + dec(A) + ".", only if flag bit 0 is set)
}
m = event id = SHA-256(UTF-8 of [0, pubkey, created_at, kind, tags, content] serialized as in NIP-01)
signature = BIP340-Sign(secret key, m)
```

`hex` is lowercase hexadecimal; `dec` is base 10 with no leading zeros or separators. The tags are in
exactly this order. Every value comes from the ring, the document, the key record and the Bitcoin block,
so a verifier rebuilds the event and checks the signature over its id; the event itself never has to be
stored or published.

* For an anchored seal the event's time is block A's header time, because a Nostr event needs a real
  time and the ring's field holds the block height. A verifier gets it from the same sources as the
  block's hash (section 11.3). A stamp made before block A was mined cannot carry that time.
* A signing client MUST compare the event the signer returns with the event it asked for, field by
  field, and refuse it if anything differs (a signer that adds a tag or changes the time makes a
  signature no verifier can rebuild).
* The signed stamp event is a valid Nostr event. Anyone holding the document, the seal and the key record
  can rebuild it and publish it to relays; it then says, publicly, that this key stamped a file with this
  hash at this time. The `d` tag is unique to each stamp (the document hash and the timestamp field), so
  one stamp never replaces another.
* A stamped PDF of version 2 SHOULD attach the signed event as `digihan-stamp.json`. A verifier does not
  need it.
* Kind 30078 is shared with the key record (section 7). A verifier MUST NOT take an event whose `d` tag
  starts with `digihan-stamp:` as a key record.

## 7. Keys and the center registration

* The signer's key is a BIP340 x-only public key (32 bytes). It is published as a Nostr public key:
  `npub` = bech32("npub", public key), as in NIP-19.
* A seal that commits its center has a **registration**: a Nostr event (NIP-01), signed by the same key:
  * `kind`: 30078 (application data, NIP-78)
  * `tags`: `["d", "digihan-center:<center_hash hex>"]`, `["center_hash", "<center_hash hex>"]`
  * `content`: `{"app": "DigiHan", "format": "v0.3", "center_hash": "<hex>"}`

  Each artwork gets its own record (the `d` tag carries the hash), so old seals keep verifying after
  a signer changes artwork. Records also carry `["f", "<key id>"]`, an `alt` tag and (from release 0.7.9)
  `["t", "digihan"]`, so relays can be asked for every DigiHan record; the draft NIP
  ([nip/NIP-DIGIHAN.md](nip/NIP-DIGIHAN.md)) defines the full record.
* The stamping page sends the registration to Nostr relays (`wss://relay.damus.io`, `wss://nos.lol`,
  `wss://relay.primal.net`) when a seal is made, and again when the signer asks. A relay's `OK` answer
  (or `duplicate:`) counts as saved. A verifier holding only a scanned seal asks relays for
  `{"kinds": [30078], "#f": ["<key id>"]}`. Nothing about any document is sent.

## 8. Verification

1. Read the ring (section 3) and correct it with Reed–Solomon. If it cannot be corrected, the seal is unreadable.
   The seal is the outermost ring. The center artwork may itself show a seal, ring and all (a picture of
   a seal used as artwork); a ring inside another seal's center artwork is artwork, and a reader MUST NOT
   take it as the seal. A reader that reads a ring SHOULD look for a larger ring around it and, if one
   encloses it, read that one instead.
2. Check version and flags (section 5).
3. Find the public key whose fingerprint matches. The fingerprint is only an index: confirm
   SHA-256(public key)[0:8] equals it.
4. Compute `doc_hash` over the exact document bytes the verifier will show the reader.
5. If flag bit 2 is set, take `center_hash` from a registration for this key whose own signature is valid.
6. If flag bit 0 is set, get the anchored block's hash (section 11.3).
7. Build `m` (section 6.1 for version 1; for version 2, the stamp event's id, section 6.2, which needs
   block A's header time for an anchored seal) and check the BIP340 signature with the public key.
8. If an OpenTimestamps proof for this seal is available, check it (section 11.2).
9. If valid, show the reader: the public key, and who signed only as section 14 allows; the time (the signer's
   statement, or the proven window); and, if committed, the registered artwork beside the scanned seal so a person
   can compare them. A matching artwork shows that the center was not swapped onto this ring; it does not show who
   signed, since anyone can register a copy of any artwork.

A verifier MUST present the document it checked (for a PDF, the attached original), never a different
rendering of it. This defeats files that look different in different viewers.

**The copy shown (release 0.7.11).** A stamped PDF and a stamped picture also show a copy for reading: the pages
after a cover page, the document's own pages with the seal drawn on one of them, or the picture with the seal in a
corner. That copy is not signed, and can be changed without touching the seal, the seal data or the attached file.
A verifier SHOULD let the reader open the signed file itself, and SHOULD compare the pages a stamped PDF shows with
the signed file's pages, saying plainly when they differ or were not compared. The reference rules
(`web/scanner/pagecheck.js`, `python/pagecheck.py`):

* Cover page layout: page 1 is the stamp's own page (its words are not signed; it may carry links, no other
  actions); the pages after it are the signed file's pages, object by object (the page with what it inherits from
  the page tree; its place in the tree, `/Parent`, is not compared), in order, with none added or missing.
* Seal on the page: every page is the signed file's page, object by object. The seal page's drawing is the signed
  page's drawing inside `q … Q`, followed by a drawing that places exactly one picture, upright, in the box
  `/DigiHanSealBox` records, and that picture reads as this seal. Resources may gain only fonts, and pictures, that
  the page's own drawing never names.
* Anything in the document that can change what is shown and that the signed file does not have is a difference:
  `/OpenAction`, `/AA`, `/AcroForm`, `/OCProperties`, `/Collection`, `/Names /JavaScript`.
* The stamping tools write each object once and use no object streams. A file with an object written twice, or an
  object stream, was changed after it was made (a PDF viewer and a checker may then read different versions of an
  object), so a match cannot be confirmed.
* A verifier SHOULD read every set of seal data the file holds outside attached files, and refuse a file that
  holds more than one.
* A verifier MUST read the seal data, the seal's picture, the signed file's name and the attached files from the PDF's
  own objects only, never from inside the data of an attached file (release 0.8.0): a stamped PDF attached to another
  one (section 15.3) has its own seal data and seal picture, which are not the outer PDF's. A stream's `/Length` given
  as a reference is looked up, so an attached file's data is skipped whole.
* A stamped PDF of a picture (release 0.7.12): page 2 draws two pictures and nothing else: the signed picture
  itself (a JPEG's exact bytes; a PNG's pixels, within 2 levels), turned as its EXIF orientation says and no other
  way, in its own proportions, wholly inside the page, drawn first; and a line of words that covers none of it. Page 2
  is not turned (`/Rotate`), not scaled (`/UserUnit`) and carries no annotations or actions.
* A stamped picture (release 0.7.12): the picture shown is the signed picture, upright and drawn as the stamping page
  draws it (smaller past 16 million pixels), the same size, outside the seal's corner: the white disc, 1.2 times the
  seal across, and the website's label under it, at most 0.2 times the seal tall. The verifier finds the corner by
  reading the seal from the picture shown, and that seal must be this seal. Compared on white in 8 x 8 blocks, the
  mean difference of red, green and blue: at most 3 for a PNG; at most 9 for a JPEG, or for a picture drawn smaller.
* Attached files (release 0.7.12): a verifier SHOULD name every file a PDF viewer would list as attached (the
  `/EmbeddedFiles` name tree, `/AF` of the document and its first page, every stream of each file) that is not the
  stamp's own: the signed file, events signed by the seal's public key (registration, stamp record), the artwork
  whose hash a registration gives, an OpenTimestamps proof over the seal's data, and files the signed PDF itself
  carries. Another file under the signed file's name SHOULD be treated as a difference.

## 9. Documents (tier 1, byte-exact)

v0.3 defines tier 1: `doc_hash` is over the exact bytes of the file. The reference PDF tool
(`python/sign_pdf.py`) embeds what a verifier needs:

* **Seal on the page.** The seal is drawn in a clear area; the exact original is attached as
  `original.pdf`. Metadata: `/DigiHanPayload` (payload, hex), `/DigiHanSealPage` (1-based),
  `/DigiHanSealBox` ("x_mm,y_mm,size_mm,quiet_zone_mm" from the top left), `/DigiHanFormat`.
* **Cover sheet.** If the PDF already carries an electronic signature, it is not modified: a cover
  page holds the seal and the signed file is attached unchanged. `/DigiHanSealedFile` names the attachment.

* **Registration record.** The signer's registration record (section 7) MAY be attached as
  `digihan-registration.json`, named by `/DigiHanRegistration`, so a verifier needs no separate file. A
  verifier uses it only if its own signature is valid and its key matches the seal's key id.
* **Center artwork.** The registered artwork MAY be attached as `digihan-center.png` (its exact bytes,
  so a verifier can show it beside the scanned seal after checking its hash against the registration).
* **Time proof.** An OpenTimestamps proof (section 11.2) MAY be attached as `seal.ots`. The reference
  tool writes it into a new file (`python/timestamp.py attach`); the stamped PDF is not changed.

**A stamped picture (PNG).** For a PNG file, the stamping page can also write a copy of the picture with
the seal drawn in one corner, on a white disc, 3% of the shorter side from the edges (in a bottom corner,
above the website line, if the stamping page was asked to show one under the seal). The seal signs the
ORIGINAL picture's bytes; the copy's own bytes are not what was signed. The copy carries what a verifier
needs inside its own file, before `IEND`:

* `tEXt` chunk `DigiHanPayload`: the payload, hex. `tEXt` chunk `DigiHanFormat`: a description.
* One private chunk `dhFl` per file: 1 byte version (1), the file name in UTF-8, a 0 byte, then the
  file's exact bytes. The files are the original picture, and MAY include `digihan-registration.json`,
  `digihan-center.png` and `seal.ots`, with the same meaning as the PDF attachments above.

**The seal's look in a stamped picture.** The seal MAY be turned (the stamping page allows -15° to +15°;
readers find the start of the ring by its sync pattern and key bridge at any angle). It MAY be drawn with
no white disc and no paper behind it (a transparent background), or on a partly see-through white disc.
On a picture, the ring's ink (vermilion, 178/56/44) is then not always darker than what is behind it, so
a reader that finds no seal in grey SHOULD read the picture again by the ink's colour: dark where a pixel
is red to orange, by how much colour it has, and white elsewhere. The stamping page reads every stamped
picture back this way before offering it.

**A stamped picture (JPEG).** For a JPEG file, the copy is a JPEG and carries the same things in APP10
segments (marker `FF EA`), placed after the picture's own leading APP segments. Each segment's data starts
with `DigiHan` and a 0 byte, then one kind byte:

* Kind 1, text: the key, a 0 byte, the value (`DigiHanPayload`, `DigiHanFormat`, as for PNG).
* Kind 2, a part of a file: the file's number (1 byte), the part's number and the number of parts (2 bytes
  each, big-endian), then the part. A file's parts joined in order hold what a PNG's `dhFl` chunk holds.

The copy is drawn upright: if the original carries an EXIF orientation, the copy is turned by it and
carries none. The original inside is unchanged.

**Location in a photo.** A JPEG or PNG original may carry the place it was taken (EXIF GPS, or XMP). The seal
signs the original's exact bytes, so the location cannot be removed without breaking the seal: the stamped
PDF and the stamped picture carry it, and so does any public copy (section 13). A stamping client SHOULD
say so before stamping such a file.

A verifier reads the seal from the picture's pixels, then checks it against the original found inside.
Programs that rewrite pictures (most messaging and social apps) drop these chunks and segments; the
original is then needed separately.

Later tiers (canonical content, printed canonical string) are not yet defined.

## 10. Changes

**v0.5 (from v0.4).** Payload version 2, the stamp event (section 6.2): the signature is made over a
Nostr event built from the same parts, so Nostr signer apps can stamp. The ring, the payload layout, the
flags and the time proofs are unchanged; version 1 seals are unchanged. Clarified 2026-11-24: the seal is
the outermost ring, and a ring drawn in the center artwork is artwork (section 8, step 1); the format is
unchanged. Added 2026-11-24: the stamped JPEG picture (section 9); the ring and payload are unchanged. Added 2026-11-25: public records and public
copies (section 13, optional) and the note on location in a photo (section 9); the ring, payload and
signatures are unchanged. Added 2026-11-26: who signed (section 14): a reader names a signer only from a public
key the user saved, a list the reader trusts, or a NIP-05 name its domain confirms; a public key that came with
the seal is shown as unknown (also section 1 and section 8, step 9). The format is unchanged. Added 2026-12-13
(release 0.8.0): registered seals and notarized documents (section 15), and the rule that a verifier reads a PDF's
own objects only (section 8); the ring, payload and signatures are unchanged. Added 2026-12-13 (release 0.9.0): the
reference pages for registering a seal and notarizing a document (15.6), and a registered seal on a notarized record
(15.5). Added 2026-12-13 (release 0.11.0): cancelling a seal or a registration (section 16, including the registry's
`cancelled` list) and replacing a stamp (section 17); the canonical JSON profile named `digihan-canonical-json/1`
(15.1), with the same bytes as before. The ring, payload and signatures are unchanged. Added 2026-12-28 (release
0.12.0): what a reader says about a public record when only the seal is at hand (13.3). Added in release 0.13.0: how a
reader may read a ring with a part missing (section 3); the ring is unchanged, so seals already made can be read this way.

**v0.4 (from v0.3).** Flag bit 0 defined: anchored seals, "made no earlier than block A" (section 11.1).
OpenTimestamps proofs over the payload, "existed no later than block B" (section 11.2). Block data from a
node or from two sources that agree (section 11.3). The ring, the payload layout and plain seals are
unchanged.

**v0.3 (from v0.2).**

* Signing tag renamed from "RingSeal/v1" to "DigiHan/v1".
* Bit 0 moved from 3 o'clock to 12 o'clock, under the key bridge.
* Guard band widened from 0.9 mm to 1.2 mm (center radius 15.65 → 15.35 mm).
* Decoders keep only plausible bridge readings (within 2.5° of the median offset) and refine the
  start angle separately when retrying without the bridge calibration.
* One size only (45 mm / 0.6 mm); the 40 mm test profile is dropped.

## 11. Time proofs

### 11.1 No earlier than: the block anchor

Flag bit 0 (value 1) marks an anchored seal. The 5-byte timestamp field holds a Bitcoin block height A
(big-endian), and the signed message ends with block A's 32-byte hash in display order (as
`bitcoin-cli getblockhash A` prints it):

```
m = TaggedHash("DigiHan/v1", doc_hash ‖ A(5) ‖ fingerprint(8) [‖ center_hash] ‖ block_hash)
```

A verifier gets block A's hash (section 11.3) and checks the signature with it. If it verifies, the seal
was made after block A was mined. For payload version 2, block A's height and hash are in the stamp
event's `block` tag and block A's header time is the event's time (section 6.2). A signer SHOULD anchor at least two blocks below the chain tip. A v0.3
verifier rejects an anchored seal, because bit 0 is reserved in v0.3.

### 11.2 No later than: OpenTimestamps

The proof is an OpenTimestamps detached proof (the standard `.ots` file format, opentimestamps.org) whose
file hash is SHA-256 over the seal's 78-byte payload. A verifier:

1. computes SHA-256 of the payload read from the ring and requires it to equal the proof's file hash;
2. follows the proof's operations to each Bitcoin block attestation (height B, message = a merkle root);
3. gets block B's merkle root (section 11.3) and compares; the lowest block number that matches is the
   bound: the seal existed no later than block B;
4. if the seal is also anchored at block A, requires A ≤ B; otherwise the seal is reported as not valid.
   A seal with both proofs is **bookended**; a verifier SHOULD state its window as "Sometime between and
   including Block A and Block B".

Pending attestations (calendar addresses) prove nothing until completed. Where proofs are kept:

* in a stamped PDF, as an attached file named `seal.ots` (a verifier MAY accept any attached file that
  starts with the OpenTimestamps file header);
* beside the seal data file, as `<name>.ots`;
* published by a site at `ots/<hex SHA-256 of the payload>.ots`, relative to its scanner.

### 11.3 Block data

The verifier's own Bitcoin node needs no trust. Otherwise a verifier SHOULD ask at least two independent
sources and MUST refuse an answer they disagree on. Block times can be off by up to about two hours;
block numbers are exact.

See [docs/TIME-PROOF.md](docs/TIME-PROOF.md).

## 12. Also planned

* The center registration as a Nostr NIP: draft in [nip/NIP-DIGIHAN.md](nip/NIP-DIGIHAN.md). It adds an
  `f` tag (the key id) so a verifier holding only a scanned seal can find the key on relays.
* A way to carry a time proof for a seal that is neither in a PDF nor on a site (for example a Nostr event).

## 13. Public records and public copies (optional)

Everything above works with nothing published. A signer MAY publish a stamp, in two parts:

* a **public record** on Nostr relays: this key stamped a file with this SHA-256 hash, and the ring's payload;
* **public copies** of the stamped PDF or stamped picture on Blossom servers (BUD-01, BUD-02), named in the
  record. A stamped file carries the original, so a public copy makes the original public too.

Neither changes the ring, the payload or the signature. A record proves only that its key published it; a
reader still checks the seal (section 8) against the original.

### 13.1 The public record

An addressable Nostr event (NIP-01), signed by the seal's key:

```
kind       30078
created_at the time it was published (not the stamp's time)
tags       ["d", "digihan-record:" + hex(SHA-256(payload))]
           ["x", hex(doc_hash)]                          the original's SHA-256, as signed (section 6)
           ["payload", hex(payload)]                      the ring's 78 bytes
           ["copy", hex(SHA-256(file)), mime, dec(size), server, ...]   one per public copy, OPTIONAL
           ["alt", "DigiHan stamp record: a seal on a document, made public"]
           ["t", "digihan"]                               from release 0.7.9: relays can be asked for every DigiHan record
content    "DigiHan stamp. Document SHA-256: " + hex(doc_hash) + "."
```

* `d` is unique to the seal, so a newer record for the same seal replaces the older one on relays (kind 30078
  is addressable by kind, key and `d`).
* `copy` lists a stamped file's SHA-256 (its Blossom address), its type and size, then the base URLs of the
  servers that stored its exact bytes. The copy listed first is the one a reader SHOULD fetch first.
* The record carries no `f` tag, so a lookup of the key's registration by key id (section 7) never has to
  page through a signer's records.
* The sending client uses the same relays as the registration (section 7).

### 13.2 Public copies

* The client asks each server first (`HEAD /upload`, BUD-06), then uploads (`PUT /upload`, BUD-02) with an
  authorization event (kind 24242, BUD-11) signed by the seal's key: `["t", "upload"]`, an `expiration` a few
  minutes ahead, and one `x` tag per file. A server that refuses, or whose answer names a different SHA-256,
  is left out of the `copy` tag.
* A stamped file that is being made public carries `DigiHanPublish` = `blossom`: in a PDF's document
  information, in a PNG's `tEXt` chunk, or in a JPEG's DigiHan text segment (section 9). It is written before
  the file's SHA-256 is taken, so it is part of the public copy.
* When the time proof of such a file is finished (section 11.2), the finished file is a new file with a new
  SHA-256. The client uploads it the same way and publishes the record again with the finished copy listed
  first. The earlier copy stays where it was stored: a Blossom address cannot be withdrawn from every server.
* If a relay answers that the key has no Blossom server list (kind 10063, BUD-03), the client publishes one
  naming the servers that stored a copy. If the key has one, it is used and left as it is: the list is
  replaceable, and publishing a new one would replace a list the signer made elsewhere. If no relay answers,
  no list is published.

### 13.3 Finding a record

* **From a scanned seal.** Once the key is found (section 7), ask the relays for
  `{"kinds": [30078], "authors": ["<pubkey>"]}` and pick the record whose `d` matches; the relays learn the
  key, as they do for the registration. If the key is not known, or the answer may have been cut short by a
  relay's limit, `{"kinds": [30078], "#d": ["digihan-record:<hex>"]}` finds it directly; the relays then learn
  which seal is being checked.
* **From an original.** `{"kinds": [30078], "#x": ["<hex SHA-256 of the file>"]}`; the relays learn the file's hash.
* A reader MUST check that the record's signature is valid, that its `d` is `digihan-record:` and the SHA-256 of
  its `payload`, that the payload's key id is the record key's (`SHA-256(pubkey)[0:8]`), and, from a scanned
  seal, that the payload is the one read from the ring.
* A downloaded copy MUST have the SHA-256 named in its `copy` tag. It is then checked like any stamped file:
  its seal data must be the ring's payload, and the seal is checked against the original inside it.
* With no copy to download, a record still lets a reader check the signature against the record's `x` hash.
  That shows the key signed a file with that hash; it does not show which file the reader holds.
* **Only the seal is at hand** (release 0.12.0). A reader that finds a record SHOULD say so without waiting for the
  file: that a public record of this stamp exists, the time it states (`created_at`), the file's SHA-256, whether the
  seal's signature matches that hash, and that which file it is, is not known yet. `created_at` is stated by the
  signer; relays do not prove it, and a reader MUST NOT present it as proven. A reader that found none SHOULD say
  whether any relay answered: a record is optional, and its absence says nothing against the stamp.

## 14. Who signed (reader rule; optional name)

A valid signature (section 8) shows only that the private key of a given public key signed the document. Where
that public key came from decides what a reader may say about the signer.

### 14.1 What a reader shows

* A reader MUST NOT present a public key as known, or name a signer, because the public key came with the seal:
  from a registration carried inside the stamped file (section 9), a registration file, a relay (section 7) or a
  public record (section 13). Whoever made the seal put it there.
* A reader MAY present the signer as known only when the public key is one of:
  1. a public key the reader's user saved;
  2. a public key on a list the reader itself trusts (the reference scanner: the sample seals listed on digihan.org);
  3. a public key whose name is confirmed by its domain (14.2).
* Otherwise a reader SHOULD say that the signature is valid and that the signer is unknown, show the full public key
  (`npub`) so it can be checked with the signer, and offer to save it.

### 14.2 The signer's name (optional)

* The name is a NIP-05 identifier (`name@domain`; `_@domain` is shown as `domain`) in the public key's Nostr
  profile: the newest valid kind 0 event of that public key, field `nip05` of its content.
* The name counts only when `https://<domain>/.well-known/nostr.json?name=<name>` answers with JSON whose
  `names.<name>` is the public key (hex, compared in lower case). The reader MUST NOT follow a redirect (NIP-05). A
  domain that cannot be asked (no answer, a redirect, or a browser not allowed to read it because the file is sent
  without `Access-Control-Allow-Origin: *`) confirms nothing, and the signer stays unknown.
* A name the domain answers against (it lists another public key under the name, does not list the name, or has no
  file) is false: a reader MUST NOT show it as the signer, and SHOULD warn that the name is not confirmed.
* The name is not in the ring, the payload or any registration. A signer can add or change it at any time, and it
  applies to every seal made with the private key.
* Asking for the profile sends the public key to the relays; asking the domain tells the domain that someone is
  checking that name.
* A client that publishes the profile for the signer SHOULD keep every other field of an existing profile (kind 0
  is replaceable), and SHOULD publish nothing when no relay answered the request for the existing profile.

## 15. Registered seals and notarized documents (release 0.8.0)

A notary can stand behind a seal in two ways, both made only of ordinary DigiHan payloads (section 4) and files:

* a **registered seal** (実印, jitsuin): the notary checks the person in person and registers the seal's public key
  and artwork to them. The notary's ring is drawn around the person's seal;
* a **notarized document**: the person stamps a document; the notary stamps a certificate that carries the person's
  stamped file unchanged.

Neither tells a reader who is a notary. That comes only from outside the files (15.4). The reference code is
`web/scanner/notary.js` and `python/notary.py`.

### 15.1 The declaration file

The registration is a file, `digihan-declaration.json`, in the canonical JSON profile `digihan-canonical-json/1`
(named in release 0.11.0; the bytes are the same as before):

* one JSON value, UTF-8, with no byte order mark and no whitespace between tokens (separators `,` and `:`);
* object keys are ASCII and sorted by byte value, at every level, including objects inside arrays; no key twice;
* numbers are integers from −(2^53 − 1) to 2^53 − 1, written in decimal with no sign for positive values, no
  leading zeros, no fraction and no exponent;
* strings are written as UTF-8, not escaped, except `"` as `\"`, `\` as `\\`, and U+0000 to U+001F: U+0008 `\b`,
  U+0009 `\t`, U+000A `\n`, U+000C `\f`, U+000D `\r`, the others `\u00xx` (lowercase hex); a string MUST NOT hold a
  lone surrogate;
* `true`, `false` and `null` as written.

This is what `JSON.stringify` writes for such a value once its keys are sorted, and what Python's
`json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` writes. A file that is signed by its exact
bytes MUST be in this profile; a reader checks the bytes it has and does not re-encode them. The reference code is
`DHS.canonical` (`web/sealer/dhseal.js`) and `notary.canonical` (`python/notary.py`); test vectors are in
`tests/vectors`. The declaration's fields:

| Field | Value |
|---|---|
| `format` | `"digihan-declaration-v1"` |
| `act` | `"registration"` |
| `public_key` | the person's public key (64 hex) |
| `artwork_sha256` | SHA-256 of the person's registered artwork (64 hex) |
| `name` | the name the notary checked, as the person wants it shown |
| `id` | reserved, `null` |
| `challenge` | 32 random bytes from the notary's device (64 hex) |
| `challenge_sig` | the person's BIP340 signature over the challenge (128 hex), 15.2 |
| `notary` | `{name, public_key, commission, commission_expires, jurisdiction}`, as the notary states them |
| `time` | the registration's time, Unix seconds |

### 15.2 The challenge

The notary's device shows `challenge`; the person's device signs, with the seal's private key,

    m = taggedHash("DigiHan/challenge", challenge ‖ person public key (32) ‖ notary public key (32) ‖ time (5 bytes, big-endian))

and shows the signature back. This shows that the person holds the private key of the public key being registered,
at that notary, at that time.

### 15.3 The notary's ring

The ring is an ordinary payload (section 4), flags 0 (no artwork, no anchor), in which the notary's private key
signs the declaration file's exact bytes at the declaration's `time`. It is drawn around the person's seal at
`Geometry(58.2, 4, 0.6)` (outer diameter 58.2 mm, 4 tracks, 0.6 mm cells), in black; its locator is the second line
of the double rim. A stamped PDF MAY also keep the ring as text in its document information, key
`/DigiHanRegistrationRing` (156 hex), and MAY attach the declaration.

A reader that reads the ring checks, with the declaration (attached, published with a sample seal, or loaded by the
reader's user):

1. the ring's fingerprint is the notary public key's the declaration names, and its signature is valid over the
   declaration's bytes; flags 0; the ring's time is the declaration's `time`;
2. `public_key` is the seal's public key, and `artwork_sha256` its registered artwork;
3. `challenge_sig` is valid (15.2);
4. for a seal not tied to a Bitcoin block, the seal's time is not more than one hour before `time`.

A drawn ring and a ring in the document information MUST be the same ring, and a file MUST NOT hold two. Without
the declaration the ring is not checked, and a reader MUST say so. Reading the ring needs about 11 pixels per mm.

### 15.4 Who is a notary

A reader MAY present a ring or a certificate as a notary's only when the notary's public key is:

1. on the **public registry of notaries**: a Nostr event, kind 30078, `d` tag `digihan-notaries`, signed by the
   provider's public key, content `{"format": "digihan-notaries-v1", "notaries": [...]}`; each entry has
   `public_key`, and MAY have `name`, `commission`, `jurisdiction`, `enrolled` (a date), `commission_expires` (a
   date) and `status` (`"suspended"` entries do not count); from release 0.11.0 the content MAY also hold
   `cancelled` (16.3). The provider's public key is not published yet. The
   provider publishes the signed event to Nostr relays and MAY also put the same event, as JSON, on a website
   (`notaries.json` on digihan.org); a reader takes the newest event with a valid signature from either, since neither
   the site nor a relay can change it. The reference provider's page is `web/sealer/notaries.html` (release 0.10.0);
2. on a list the reader trusts (the reference scanner: digihan.org's sample list, for the examples only: an entry
   with a `notary` field).

The registration's `time` (for a ring) or the notary's seal's time (for a certificate; the block's time for a seal
tied to a Bitcoin block) MUST fall within `enrolled` and `commission_expires`; otherwise the notary was not
commissioned then, and a reader MUST say so. A notary found nowhere is shown as not confirmed: the declaration or
certificate is then only what its maker wrote. The ring and the certificate are what the registry and list attest;
the person's own public key need not be on any list.

### 15.5 The notarized document

1. The person stamps the document as usual (section 9): the record, a stamped PDF.
2. The notary makes a certificate PDF. It carries the record, attached unchanged, and the facts,
   `digihan-certificate.json` (JSON, any layout):

| Field | Value |
|---|---|
| `format` | `"digihan-certificate-v1"` |
| `act` | the notarial act, e.g. `"acknowledgment"` |
| `in_person` | `true` |
| `signer_name` | the name the notary checked |
| `signer_public_key` | the person's public key (64 hex) |
| `record_name`, `record_sha256` | the attached record's name and SHA-256 |
| `record_stamped_at` | the time field of the person's seal (Unix seconds; a block height for a seal tied to a block) |
| `notary` | as in 15.1 |
| `time` | the certificate's time, Unix seconds |

3. The notary stamps the certificate PDF with the notary's seal (drawn in black with a ridged edge, so a reader can
   tell it from the person's seal on paper; the format does not depend on it).

A reader that has checked the notary's seal over the certificate checks inside it:

* `notary.public_key` is the public key of the seal on the certificate; `in_person` is `true`; `time` is within one hour of that seal's
  time (within three hours of the block's time for a seal tied to a block);
* a file attached to the certificate has `record_sha256`; it holds exactly one set of seal data; that seal is valid
  over a file attached inside the record, with a registration carried in the record; no other file inside the
  record has that file's name;
* `signer_public_key` is that seal's public key; `record_stamped_at` is its time field; the person's seal is not
  later than the notary's (when both are tied to blocks, or neither);
* the record's pages are the document's pages (section 8, the copy shown).

The certificate names the person; the notary, confirmed as in 15.4, attests to it. A reader SHOULD let its user
open the person's document itself. When the record's seal is a registered seal (its ring in the record's document
information and the declaration attached to the record), a reader checks that ring too (15.3); a ring that does not
match its declaration is a failure, and a ring without its declaration is not checked.

### 15.6 The reference pages (release 0.9.0)

`web/sealer/register.html` ("Registered seal (Jitsuin)", served at `/register`) registers a seal between two phones,
offline, with QR codes. Each code is a prefix and URL-safe base64 (no padding) of a JSON object with `"v": 1`:

| Code | Shown by | Content |
|---|---|---|
| `DIGIHAN-REG1:` | the notary | `c` the challenge (64 hex), `n` the notary's public key, `t` the time, `d` the notary's details (`name`, `commission`, `commission_expires`, `jurisdiction`) |
| `DIGIHAN-REG2:` | the person | `c` the same challenge, `p` the person's public key, `a` the artwork's SHA-256, `s` the challenge signature (15.2) |
| `DIGIHAN-REG3:` | the notary | `c` the same challenge, `r` the notary's ring (156 hex), `m` the name, or `null` |

The notary's page accepts `REG2` only within 90 seconds of `t`. Both pages build the declaration (15.1) from these
fields; the person's page keeps it only if the ring is valid over its bytes (15.3). The page needs the private key on
the phone (a private key file): a Nostr signer, or a private key kept elsewhere, cannot answer in time.

A private key file MAY carry, besides its own fields, `registered` (`{"ring": hex, "declaration": the declaration's
exact text}`) and `notary` (the notary's details, as in `REG1`). The stamping page draws a seal whose file carries
`notary` as the notary's seal (black, with 240 shallow ridges from 22.45 to 22.9 mm, fused to the rim); and a seal
whose file carries `registered`, when the person leaves "Show it as a registered seal" ticked, with the notary's ring
around it (a picture 61 mm across), the ring in `/DigiHanRegistrationRing` and the declaration attached as
`digihan-declaration.json`. `/DigiHanSealBox` gives the whole picture's box. A stamped picture (a picture with the seal
in a corner) shows the plain seal.

The notary's page makes the certificate (15.5): one page, drawn as a picture so a name in any script shows as written,
with the record and `digihan-certificate.json` attached; the stamping page then stamps it with the notary's seal.

## 16. Cancelling a seal or a registration (release 0.11.0)

A seal's private key can be lost, stolen or exposed, or its owner can stop using it. A **cancellation** tells readers
not to trust stamps made with that seal from a stated time. It does not change any stamp or any seal: a reader that
knows of it reports it. The reference code is `web/scanner/notary.js` (`cancellationEvent`, `readCancellation`,
`laterNotices`) and `python/notary.py`.

### 16.1 The seal's owner cancels the seal

An addressable Nostr event, signed by the seal's own private key:

```
kind       30078
created_at the time it was signed
tags       ["d", "digihan-cancel:" + key id + ":" + dec(created_at)]
           ["f", key id]                                  hex(SHA-256(public key)[0:8]), as in section 7
           ["t", "digihan"]
           ["t", "digihan-cancel"]
           ["alt", "DigiHan: a seal cancelled by its owner"]
content    JSON (any layout) with these fields:
           {"format": "digihan-cancel-v1", "public_key": <64 hex>, "from": <Unix seconds>,
            "reason": "lost" | "stolen" | "retired" | "other"}
```

* `public_key` is the seal's public key, and the `f` tag its key id. For a cancellation of the seal itself, the event's
  `pubkey` MUST be `public_key`.
* `from` is the time from which stamps are not to be trusted. It MAY be earlier than `created_at` (the private key
  may have been exposed before it was noticed) and MUST NOT be later; a reader takes the smaller of `from` and
  `created_at`. A reason a reader does not know counts as `"other"`.
* The owner sends it to the relays the registration uses (section 7) and SHOULD keep it as a file
  (`digihan-cancel-<key id>.json`), to give to anyone who checks the owner's stamps. The reference stamping page keeps
  it with the seal (the private key file's `cancelled` field: `{from, reason, at, event}`) and stamps no more with it.

### 16.2 The notary cancels a registration

The notary named in a declaration (15.1) can cancel that registration: the same event, signed by the notary's private
key, with `"registration"` in the content: the declaration file's SHA-256 (64 hex), and its first 16 hex digits after
the `d` tag's time (`"digihan-cancel:" + key id + ":" + dec(created_at) + ":" + first 16 hex digits`). `public_key` and
the `f` tag are the registered seal's. Its `alt` is `"DigiHan: a registered seal's registration cancelled by its
notary"`. It counts only when its `pubkey` is the declaration's `notary.public_key`. It cancels the registration, not
the seal: from `from`, a reader no longer shows the seal's stamps as registered.

### 16.3 Cancelled on the registry

A seal whose private key is lost with every copy cannot be cancelled by its owner. The provider of the registry of
notaries (15.4) can list it: the registry's content MAY hold `"cancelled": [...]`, each entry
`{"public_key": <64 hex>, "from": <Unix seconds>, "reason": ..., "registration": <64 hex, OPTIONAL>}`. Without
`registration` the entry cancels the seal; with it, only the registration whose declaration has that SHA-256. The
registry is signed by the provider's private key, so neither the seal's private key nor a relay can remove an entry.

### 16.4 What a reader does

* With a stamp's public key and key id known, the reader asks the relays for
  `{"kinds": [30078], "#f": ["<key id>"], "#t": ["digihan-cancel", "digihan-replaces"]}`, and takes cancellations
  from files its user gives it (a cancellation file, or one attached to the stamped file) and from the registry.
* It keeps only events with a valid signature and a `d` tag, `format`, `f` tag and `public_key` that agree, and only
  those by a signer allowed above. Of several, the earliest `from` counts.
* A cancelled seal's stamp counts only when an OpenTimestamps proof (11.2) puts the seal in a Bitcoin block whose
  time is earlier than `from`. A time the seal states, or a block anchor (11.1), proves nothing here: whoever holds
  the private key can state any time, and an anchor shows only "no earlier than". Otherwise the reader MUST say the
  seal was cancelled and MUST NOT show the stamp as valid without saying so.
* A cancelled registration: the seal's signature is unaffected; from `from` (with the same OpenTimestamps rule) the
  reader MUST NOT show the seal as registered without saying the registration was cancelled.
* A reader that found no relay answering cannot know there is no cancellation, and SHOULD say it looked and where.

### 16.5 Limits

* Anyone holding the private key can sign a cancellation, including a thief; a cancellation can only take trust
  away, so that does no harm beyond what holding the key already allows.
* A relay may drop an event, and the same private key can ask relays to delete it (NIP-09): a thief could try to have
  the owner's cancellation deleted. The owner SHOULD keep the file and give it out; a reader SHOULD keep cancellations
  it has seen; the registry's list (16.3) cannot be deleted that way.
* Notices carry the `f` tag. A reader looking up a key's registration by key id (section 7) SHOULD not let many
  notices crowd it out: it can raise its limit, or page back with `until`.

## 17. Replacing a stamp (release 0.11.0)

A signer who stamps a corrected document can say that it replaces an earlier one, stamped with the same seal. A
**replacement notice** is a Nostr event signed by the seal's private key:

```
kind       30078
created_at the time it was signed
tags       ["d", "digihan-replaces:" + hex(new document's SHA-256)]
           ["f", key id]
           ["x", hex(new document's SHA-256)]
           ["replaces", hex(earlier document's SHA-256)]          one per earlier document
           ["t", "digihan"]
           ["t", "digihan-replaces"]
           ["alt", "DigiHan: a stamp that replaces an earlier one"]
content    {"format": "digihan-replaces-v1", "document_sha256": <64 hex>,
            "replaces": [{"document_sha256": <64 hex>, "name": <the earlier original's file name>, "payload": <the earlier
            seal's 156 hex>}], "reason": <text, OPTIONAL>}
```

* The new stamp carries the notice as an attached file, `digihan-replaces.json` (in the stamped PDF, and inside the
  stamped picture), and the signer MAY publish it to the relays (16.4's filter finds it). The stamping page's cover
  sheet says so in one line.
* A notice counts only when its `pubkey` is the public key of the stamp it names, and its `d` and `f` tags agree with
  its content. An earlier document equal to `document_sha256` is ignored.
* A reader checking the **new** stamp, with the notice attached and `document_sha256` its original's SHA-256, says the
  stamp replaces the earlier document (by name and SHA-256).
* A reader checking the **earlier** stamp, finding a notice that lists its original's SHA-256, MUST say that a later
  stamp replaces it, with the later document's SHA-256 and the notice's time. The earlier stamp's signature stays
  valid: a replacement is the signer's statement, not a cancellation.
* Before stamping, the reference stamping page checks the earlier stamped file: its seal is this seal and its
  signature is valid over the original inside it.
