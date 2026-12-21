# Sources

This repository includes no test vectors. What it cites and reads, with the SHA-256 of each
file as read on 20 December 2026:

- RFC 10073 (M. Ounsworth, J. Gray, M. Pala, J. Klaußner, S. Fluhrer, "Composite
  Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key
  Infrastructure", November 2026), https://www.rfc-editor.org/rfc/rfc10073.txt. Not
  included; the README and the files under `docs/` paraphrase it, with section numbers and short
  quotations.
- Its Appendix E test vectors, which lamps-wg/draft-composite-sigs publishes unwrapped as
  `src/testvectors.json` at commit f0627ab34acfe1aee0abce4bee91ed2b577eab76:
  https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/f0627ab34acfe1aee0abce4bee91ed2b577eab76/src/testvectors.json.
  Not included. `tests/vectors.py` reads a copy from the path it is given, and refuses one
  with another SHA-256 than the one below.
- RFC 8032 (S. Josefsson, I. Liusvaara, "Edwards-Curve Digital Signature Algorithm (EdDSA)",
  January 2017), https://www.rfc-editor.org/rfc/rfc8032.txt, cited for §5.2.5, that an Ed448
  private key is cryptographically secure random data. Not included.
- FIPS 204 ("Module-Lattice-Based Digital Signature Standard", August 2024),
  https://doi.org/10.6028/NIST.FIPS.204, cited for ML-DSA.Sign (Algorithm 2), whose rnd is
  fresh randomness unless its optional deterministic variant sets it to zero, and, as
  rattle-mldsa's README reads them, for §3.6.1, §3.6.3 and §6. Not included, and not re-read
  for this repository beyond those points.
- RFC 5915 (S. Turner, D. Brown, "Elliptic Curve Private Key Structure", June 2010),
  https://www.rfc-editor.org/rfc/rfc5915.txt, read for ECPrivateKey (§3): version 1, the
  private key as an octet string of ceiling(log2(n)/8) octets, the parameters as a namedCurve,
  which conforming implementations always include. Not included.
- RFC 3279 §2.2.3 (Ecdsa-Sig-Value), cited by RFC 10073 for the ECDSA signature's DER; its
  encoding and strict decoding are rattle-p384's, whose SOURCES.md lists the text it read.
- Tools that the tests ran against: OpenSSL 3.5.5 (27 January 2026), whose ML-DSA-65,
  ML-DSA-87, Ed448 and ECDSA on P-384 `tests/openssl.py` drives through its command line, and
  Python's `hashlib` (SHAKE256, SHA-512 and SHA-384, for M').

```
f3c1a1e2499eec60c54a6334281b3341307214c41938230a65dbb711dafb43c0  rfc10073.txt (read; not in this repository)
a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0  testvectors.json, lamps-wg/draft-composite-sigs f0627ab (read; not in this repository)
ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3  rfc8032.txt (read; not in this repository)
5c7b3b2eb449618a581a0ac89209d5d6acc7c375689b2e91304b5dcd866151dc  rfc5915.txt (read; not in this repository)
57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b  nist.fips.204.pdf (cited; not in this repository)
```
