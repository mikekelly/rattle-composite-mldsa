# The tests, and the planted bugs

What each test suite checks, and what happened when bugs were planted in the code. The commands
are in [REPRODUCING.md](REPRODUCING.md); the claims that the tests support are in
[CLAIMS.md](CLAIMS.md).

## The tests

All run on the verified driver, and all pass.

- `tests/vectors.py`, 55 checks: RFC 10073's test vectors for the three algorithms (Appendix E),
  read from a copy that you supply and checked against its pinned SHA-256 (see
  [SOURCES.md](../SOURCES.md)). For id-MLDSA87-Ed448-SHAKE256 (19): the public key of its sk is its
  pk; its s and sWithContext verify with their contexts and not with each other's, nor over
  another message; and the driver's signatures with each context, with rnd zero and random,
  verify with their own context only and have the vector's Ed448 half, byte for byte. Their
  ML-DSA halves cannot be compared with the vector's, since Appendix E does not give the rnd
  that made it. For each ECDSA algorithm (18): the same, but that Appendix E does not say how
  its ECDSA k was made, so the vectors' ECDSA halves cannot be reproduced byte for byte and are
  only verified; also, `privatekey` of the vector's seed and d is its sk, and
  the driver's ECDSA halves, from RFC 6979, are the same for both values of rnd. The reader
  checks that the file has the 21 cases, the message and the context that the appendix
  describes, one case for each algorithm, and their lengths.
- `tests/openssl.py`, 1,094 checks with 10 rounds (4,734 with 50): the composites assembled from
  OpenSSL 3.5.5's components, with M' by Python's hashlib.
  - id-MLDSA87-Ed448-SHAKE256, 25 checks a round and 32 more: ML-DSA-87 (key from the seed,
    signing M' with the Label as its context, rnd by `hextest-entropy` or `deterministic:1`)
    and Ed448. In each round, on a random private key, message and context: the driver's public
    key and signature equal OpenSSL's, byte for byte; OpenSSL verifies each half of the
    driver's signature; and the driver rejects 17 altered signatures: each half corrupted, each
    half from another message's signature, another message, another context, the signature one
    byte short or long, the key one byte short, the halves' bytes in the other order, and
    composites that OpenSSL's components make with a wrong Label, a wrong prefix, the length
    octet left out, PH of 32 octets, ML-DSA without the Label, and Ed448 with the Label as its
    context. A context of 256 octets gives `context-too-long` from signing and `invalid` from
    verification, also for a composite over the M' whose length octet would wrap to 0. Then
    contexts of 0, 1, 254 and 255 octets, each over the empty message and another, each with
    rnd zero and random: the driver's signature equals OpenSSL's, byte for byte, and verifies.
  - Each ECDSA algorithm, 33 checks a round and 76 more: ML-DSA-65 or ML-DSA-87 as above, and
    ECDSA with SHA-384 from the ECPrivateKey, deterministic (`nonce-type:1`, RFC 6979). In each
    round, on a random seed, d, message and context: `privatekey` gives seed ‖ ECPrivateKey(d);
    the driver's public key and signature equal OpenSSL's, byte for byte; OpenSSL verifies each
    half; the driver verifies a composite with OpenSSL's randomized ECDSA, and the composite
    with (r, n − s); and it rejects 21: each half corrupted or from another message's composite,
    another message or context, one octet more or less, ML-DSA's signature alone or one octet
    shorter, the key one octet short, the halves in the other order, the DER changed four ways
    (one BER encoding that is not DER, a long-form length for the SEQUENCE; one INTEGER that is
    invalid in BER too, r with a redundant leading zero; and two wrong tags, 31 (SET) for the
    SEQUENCE and 03 (BIT STRING) for r), and
    composites with a wrong Label or prefix, the length octet left out, PH = SHA-384, ML-DSA
    without the Label, or ECDSA with SHA-512; and the 256-octet context as above. Then the
    boundary contexts as above (32), and 44 checks on private keys. Changing any one of the
    16 octets around d causes `public_key` to report `invalid-private-key` and `sign` to report
    `traditional-failed`. The writer encodes d = 0, 1, n − 1 and n in exactly 48 octets.
    For 0 and n, `public_key` and `sign` refuse the key. For 1 and n − 1, their results
    match OpenSSL's public key and signature.
- `tests/protocol.py`: for the three algorithms, 249 distinct malformed requests (an empty field
  among them: no bytes are `-`) each stop the driver with exit status 2 after it has answered
  the request before; a line that is not UTF-8 stops it with status 1; 39 well-formed edge
  cases pass (keys of other lengths, and signatures that cannot be the algorithm's, among them
  ECDSA signatures one octet outside the possible lengths, answered `invalid`; `-` for no
  bytes; ECDSA's `privatekey`; upper-case hex; empty lines; a missing final newline).

Each suite fails unless it ran the number of checks that it should, and the OpenSSL test
refuses a number of rounds below 1.

## Planted bugs

Each is an exact patch in `tests/mutations.py`, applied to the working tree
and reverted. Its docstring gives the procedure. For bugs 1–13, the original runtime
measurements used the earlier 1,082-check OpenSSL suite on a build without proofs (a
temporary, uncommitted `proved = False`), the OpenSSL test with 10 rounds and seed 1, with
rattle-p384 at `6e2e408`, whose code and contracts `17df049` keeps unchanged. Where an
ECDSA round's signature differs from OpenSSL's, the round stops, so fewer checks run, and the
count check fails too.

| Bug | Proof (`bazel build //composite_mldsa //cli:compositecli`) | Vectors (55) | OpenSSL (1,082) |
|---|---|---|---|
| 1. The Ed448 algorithm's Label: last octet changed ("…SHAKE257") | **Fails**: `representative`'s contract | 6 fail | 56 fail |
| 2. The context's length octet left out of M' (shared by all three) | **Fails**: `message_representative`'s contract | 10 fail | 143 fail; 482 run |
| 3. The Ed448 signature's halves swapped (edSig ‖ mldsaSig) | **Fails**: `assemble_signature`'s contract, and its `twin` clause | 8 fail | 72 fail |
| 4. PH of 32 octets (Ed448 algorithm) | **Fails**: `representative`'s contract | 6 fail | 56 fail |
| 5. Ed448 given the Label as its context | **Fails**: `assemble_signature`'s contract, and its `twin` clause | 8 fail | 62 fail |
| 6. The Ed448 algorithm's `verify` passes `true` for ML-DSA's verdict | **Passes**: no contract can name that verdict while ML-DSA has no functional contract | all pass | 30 fail |
| 7. The Ed448 algorithm's `verify` without its check that the context is at most 255 octets | **Fails**: `representative`'s `requires`, and `verify`'s contract and its `twin` clause | all pass | 10 fail (the composites over the wrapped M') |
| 8. The driver without its check that a field has the right length | **Fails**: under `#![never_panics]`, `text-unhex_array`'s goal that `copy_from_slice` cannot panic | (not run) | (not run) |
| 9. The Ed448 algorithm's `sign` refusing a context of 255 octets | **Fails**: `sign`'s contract, and its `twin` clause | all pass | 8 fail (the boundary contexts of 255 octets) |
| 10. The ECPrivateKey's last octet not checked | **Fails**: `ecdsa_p384::scalar`'s contract | all pass | 4 fail (that octet changed, for both algorithms) |
| 11. ECDSA given M' without its Prefix | **Fails**: `ecdsa_p384::sign`'s contract and its `twin` clause, and `split_at`'s `requires` | 8 fail | 55 fail; 482 run |
| 12. ML-DSA-65's composite always 104 octets after ML-DSA's signature, whatever the DER's length | **Fails**: `assemble_signature`'s contract, and its `twin` clause | 2 fail | 26 fail; 842 run |
| 13. ML-DSA-65's `verify` without its check that the signature's length is in [3317, 3413] | **Fails**: `mldsa_signature`'s `requires`, and `verify`'s contract and its `twin` clause | all pass | all pass: the verdicts do not change, since rattle-p384's strict decoder refuses those lengths too; only the proof sees that M' is built first |

### Bug 14. The reader and its specification both omit the last octet

On 23 December 2026, at the Git pins in [REPRODUCING.md](REPRODUCING.md), bug 14
removed the check of octet 63 from both `ecdsa_p384::scalar` and `ec_private_key_ok`,
leaving the writer unchanged. Unlike bug 10, the reader and its specification still agree.
`bazel build //composite_mldsa //cli:compositecli` failed in two places.

- In `composite_mldsa/proofs/Encoding.antt`, `ec_private_key-of-ok` could no longer
  establish that the last octet of the tail is 34 (`grind_qf`).
- In `ecdsa_p384::scalar`, `returns-clause-canonical` could no longer establish that
  encoding the returned d reproduces the input.

This was a proof check only. Bug 10 records the runtime results for the same code change.
