# Registered seal and notarized document fixtures (release 0.8.0)

Test data for `web/scanner/notary.test.js` and the notary tests in `python/tests/test_digihan.py`. Two throwaway key
pairs, a "test person" and a "test notary", made by `make_fixtures.py`; their private keys are not kept, and nothing
here is anyone's real seal or a real notarial act.

| File | What it is |
|---|---|
| `declaration.json` | The person's declaration (`digihan-declaration-v1`, SPEC.md 15.1), with the notary's challenge signed |
| `registered.json` | The notary's ring, the person's seal over `doc.txt`, both public keys, the person's registration record |
| `registered.png` | The registered seal: the person's seal inside the notary's ring, on white, about 20 pixels per mm |
| `doc.txt` | The document the registered seal signs |
| `doc.pdf` | A one-page document |
| `record.pdf` | `doc.pdf` stamped by the person with `sign_pdf.py` (the seal on the page) |
| `certificate.pdf` | The notary's certificate (`digihan-certificate-v1` attached), carrying `record.pdf` |
| `notarized.pdf` | `certificate.pdf` stamped by the notary with `sign_pdf.py` |
| `registered_record.pdf` | `record.pdf` with the notary's ring in its document information and the declaration attached |
| `cert_registered.pdf` | A certificate whose record is `registered_record.pdf`: the person's seal is a registered seal |
| `cert_registered_bad.pdf` | The same, with the declaration inside the record edited: must fail |
| `cert_other_signer.pdf`, `cert_other_time.pdf`, `cert_no_record.pdf`, `cert_decoy.pdf` | Certificates that must fail inside: another signer named, another time, the record missing, a second file under the document's name inside the record |

`python tests/notary/make_fixtures.py` makes them all again, with new throwaway keys.
