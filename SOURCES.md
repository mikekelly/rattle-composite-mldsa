# Sources

This repository includes no test vectors. What it cites and reads, with the SHA-256 of each
file as read on 20 December 2026:

- RFC 10073 (M. Ounsworth, J. Gray, M. Pala, J. Klaußner, S. Fluhrer, "Composite
  Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key
  Infrastructure", November 2026), https://www.rfc-editor.org/rfc/rfc10073.txt. Not
  included; `docs/DESIGN.md` and the README paraphrase it, with section numbers and short
  quotations.
- Its Appendix E test vectors, which lamps-wg/draft-composite-sigs publishes unwrapped as
  `src/testvectors.json` at commit f0627ab34acfe1aee0abce4bee91ed2b577eab76:
  https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/f0627ab34acfe1aee0abce4bee91ed2b577eab76/src/testvectors.json.
  Not included. `tests/vectors.py` reads a copy from the path it is given, and refuses one
  with another SHA-256 than the one below.
- Tools that the tests ran against: OpenSSL 3.5.5 (27 January 2026), whose ML-DSA-87 and Ed448
  `tests/openssl.py` drives through its command line, and Python's `hashlib` (SHAKE256, for
  M').

```
f3c1a1e2499eec60c54a6334281b3341307214c41938230a65dbb711dafb43c0  rfc10073.txt (read; not in this repository)
a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0  testvectors.json, lamps-wg/draft-composite-sigs f0627ab (read; not in this repository)
```
