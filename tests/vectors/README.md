# DigiHan test vectors (release 0.11.0)

For anyone building their own DigiHan reader or signer. `vectors.json` holds inputs and the exact outputs the
reference code gives, so another implementation can check itself against them without running ours.

**Test keys only.** The secret keys in `vectors.json` are published. They must never hold anything. Every signature
uses BIP340 with an all-zero aux value, so running `make_vectors.py` again gives the same file.

| Part | What it checks | SPEC.md |
|---|---|---|
| `keys` | public key, key id (`SHA-256(public key)[0:8]`) and npub from each test secret key | 7 |
| `canonical_json` | `digihan-canonical-json/1`: exact bytes and SHA-256 for given values; values that MUST be refused | 15.1 |
| `seal` | an artwork registration, and five payloads (version 1 and 2; with and without artwork; time stated or tied to a Bitcoin block): the signed message or stamp event, the 78 bytes, and that each is valid over the document and not over a changed one | 4 to 7, 11.1 |
| `registry` | a registry of notaries signed by the provider's test key, with a `cancelled` list; the same event read with another key does not count | 15.4, 16.3 |
| `declaration` | a declaration's canonical bytes and SHA-256 | 15.1 |
| `notices` | cancellations and replacement notices: which ones read as valid, and what they mean for one stamp (`later`), with and without a time proof before the cancellation | 16, 17 |

For a block-tied seal, the vectors give the block (height, hash, time); a reader takes them from there instead of a
block explorer. The block is made up: it is not a real Bitcoin block.

## Running the checks

    python tests/vectors/run_vectors.py     # the Python reference code (python/)
    node tests/vectors/run_vectors.js       # the browser reference code (web/)

Both run on every push (the tests workflow). To make the file again: `python tests/vectors/make_vectors.py`.

## Stamped files

The stamped PDFs and pictures the tests use are fixtures of their own, each with a README saying what it is and what a
reader must find:

* `tests/pagecheck`: the pages a PDF shows against the signed file, decoy attachments (release 0.7.11 and 0.7.12);
* `tests/notary`: registered seals, notarized documents and their failures (release 0.8.0);
* `tests/frames`: seal pictures for the optical reader;
* `python/tests/stamp_event_vector.json`: payload version 2 (release 0.5);
* `python/tests/bip340_test_vectors.csv`: the BIP340 vectors.
