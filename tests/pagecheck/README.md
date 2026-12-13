# Page check fixtures (release 0.7.11)

Test data for `web/scanner/pagecheck.test.js` and the page check tests in `python/tests/test_digihan.py`. The
private keys behind them are throwaway or published test keys: nothing here is anyone's real seal.

| File | What it is |
|---|---|
| `invoice.pdf` | A one-page document: "Invoice. Amount due: $100" |
| `invoice_stamped.pdf` | `invoice.pdf` stamped by `sign_pdf.py`, the seal on the page (a throwaway key pair) |
| `invoice_edited.pdf` | `invoice_stamped.pdf` with "$900" drawn over the amount; the seal and the attached file are untouched |
| `invoice_cover.pdf` | `invoice.pdf` stamped by the stamping page (release 0.7.11), with the test private key file in `python/tests/web_keyfile_argon2id.json` given real artwork (`make_fixtures.artwork`); no time proofs |
| `invoice_cover_edited.pdf` | `invoice_cover.pdf` with "$900" drawn over the amount on page 2 |
| `picture.jpg`, `picture.png` | An 800 x 600 receipt picture (release 0.7.12) |
| `picture_cover.pdf`, `picture_png_cover.pdf` | Those pictures stamped by the stamping page (release 0.7.12), with the same test private key file: the picture on page 2 |

`make_fixtures.py` makes the first three. The cover-page files come from the stamping page itself, in a browser.
