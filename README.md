# rattle-composite-mldsa

The composite ML-DSA signatures of [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) in
[Rattle](https://github.com/anthropics/rattle), a Rust dialect whose programs carry
machine-checked proofs, checked by its proof assistant AnTT. A composite signature combines
ML-DSA (FIPS 204) with a traditional algorithm and is valid only if both components are. Three
algorithms are built, on one combiner:

| Algorithm | OID | Components | PH |
|---|---|---|---|
| **id-MLDSA87-Ed448-SHAKE256** | 1.3.6.1.5.5.7.6.51 | ML-DSA-87, Ed448 | SHAKE256, 64 octets |
| **id-MLDSA65-ECDSA-P384-SHA512** | 1.3.6.1.5.5.7.6.46 | ML-DSA-65, ECDSA P-384 with SHA-384 | SHA-512 |
| **id-MLDSA87-ECDSA-P384-SHA512** | 1.3.6.1.5.5.7.6.49 | ML-DSA-87, ECDSA P-384 with SHA-384 | SHA-512 |

The combiner is written from RFC 10073; the components come from other Rattle libraries:
[rattle-mldsa](https://github.com/mikekelly/rattle-mldsa)'s ML-DSA,
[rattle-ed448](https://github.com/mikekelly/rattle-ed448)'s Ed448,
[rattle-p384](https://github.com/mikekelly/rattle-p384)'s ECDSA (RFC 6979's deterministic k),
[rattle-sha3](https://github.com/mikekelly/rattle-sha3)'s SHAKE256 and
[rattle-sha2](https://github.com/mikekelly/rattle-sha2)'s SHA-512.
The test driver takes its text handling and serving loop from
[rattle-mlkem](https://github.com/mikekelly/rattle-mlkem) ([NOTICE](NOTICE)).

**Status.** Research code, not audited. Constant time and the erasure of secrets are not
claimed. Everything about ML-DSA's values is tested only, not proved. Read
[the claims](docs/CLAIMS.md) before relying on it.

## At a glance

- **Proved, unconditionally** (AnTT; no axioms): the message representative
  M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M), exactly, with rattle-sha3's twin of FIPS 202
  for SHAKE256 and rattle-sha2's twin of HACL*'s specification of FIPS 180-4 for SHA-512; where
  each part of the keys and signatures lies; the ECDSA private key's encoding (RFC 5915's
  ECPrivateKey), and that reading it gives back what writing it was given; the Ed448 and ECDSA
  parts, by rattle-ed448's and rattle-p384's specifications of their code; the outcomes; that
  a context longer than 255 octets is refused; and that every failure leaves the signature all
  zero.
- **Proved given the components' hypotheses**, which they do not prove: that the Ed448 parts
  are those of rattle-ed448's twin of RFC 8032, given `EdwardsLaws`; and that the ECDSA parts
  are those of rattle-p384's twin of FIPS 186-5 and RFC 6979, given `RcbLaws`. Reading
  rattle-p384's twin as SEC 1's scalar multiplication also takes its `GroupLaws`, and as the
  standards, that p and n are prime (see its README).
- **Tested only**: everything about ML-DSA's values. rattle-mldsa's public functions have no
  functional contract yet, so the contracts here say only that some ML-DSA key, signature and
  verdict of the right length are there; that they are what ML-DSA gave for the proved inputs,
  and that they are FIPS 204's, rests on reading one call each and on the tests. That reading
  the ECDSA private key accepts nothing but the encoding of some key is read from its
  definition and tested, not proved.
- **Interoperability, tested**: RFC 10073's own test vectors (Appendix E), a byte-for-byte
  comparison with the composites that OpenSSL 3.5's ML-DSA, Ed448 and ECDSA make, and negative
  cases, all run on the verified test driver, and all pass.
- **Not claimed**: constant time, and the erasure of secrets.

These are summaries: [docs/CLAIMS.md](docs/CLAIMS.md) has the full wording of each status and
the claims table, claim by claim.

## Quick start

You need an x86-64 Linux host with AVX2, [Bazelisk](https://github.com/bazelbuild/bazelisk) as
`bazel`, Python 3 and, for one test, OpenSSL 3.5 or later. Rattle publishes no binaries: clone
[anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as
`../rattle`, at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`, and build its compiler as
its README says (it takes hours). Check both before building:

```sh
git -C ../rattle rev-parse HEAD             # 3237c1496bb7566637d2bacf51c67d8c984d4e56
sha256sum ../rattle/rattle/build/rattle     # f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0
```

Then build, which checks the proofs, and run the tests on the proved driver:

```sh
bazel build //...   # exit 0: the proofs check, and the driver has its verdict
vectors="$(mktemp -d)/testvectors.json"   # RFC 10073's test vectors are not in this repository
curl -sSLo "$vectors" https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/f0627ab34acfe1aee0abce4bee91ed2b577eab76/src/testvectors.json
python3 -I tests/vectors.py bazel-bin/cli/compositecli "$vectors"
python3 -I tests/openssl.py bazel-bin/cli/compositecli 10 1   # rounds, seed; needs OpenSSL 3.5 or later
python3 -I tests/protocol.py bazel-bin/cli/compositecli
```

Bazel fetches the component libraries at the commits pinned in `MODULE.bazel`, but for
rattle-ed448 and rattle-p384, which this development state takes from sibling checkouts of
their unpublished `roadmap` branches ([docs/REPRODUCING.md](docs/REPRODUCING.md) names the
commits). On success the build exits 0, `vectors.py` reports 55 checks and `openssl.py` 1,082, each ending `all passed`,
and `protocol.py` ends `0 failures`. [docs/REPRODUCING.md](docs/REPRODUCING.md) has the
compiler's build steps, the pins, the timings and the driver's SHA-256.

## Using it

```rust
// composite_mldsa::mldsa87_ed448
pub fn public_key(private_key: &[u8; 89], public: &mut [u8; 2649])
pub fn sign(private_key: &[u8; 89], message: &[u8], context: &[u8], randomness: [u8; 32],
            signature: &mut [u8; 4741]) -> SignOutcome
pub fn verify(public: &[u8; 2649], message: &[u8], context: &[u8], signature: &[u8; 4741]) -> bool
// composite_mldsa::mldsa65_ecdsa_p384 (and mldsa87_ecdsa_p384: 2592 + 97, 4627 + 104)
pub fn private_key(seed: &[u8; 32], d: &[u8; 48], private_key: &mut [u8; 96])
pub fn public_key(private_key: &[u8; 96], public: &mut [u8; 2049]) -> bool
pub fn sign(private_key: &[u8; 96], message: &[u8], context: &[u8], randomness: [u8; 32],
            signature: &mut [u8; 3413], signature_length: &mut usize) -> SignOutcome
pub fn verify(public: &[u8; 2049], message: &[u8], context: &[u8], signature: &[u8]) -> bool
// composite_mldsa
pub enum SignOutcome { Signed, ContextTooLong, MldsaFailed, TraditionalFailed }
```

The caller supplies the private key's bytes and ML-DSA's `randomness` (32 fresh random bytes
for FIPS 204's hedged signing, which we recommend; all zeros for its deterministic variant).
`sign` returns an outcome, with the signature all zero unless it is `Signed`; `verify` is true
exactly when the context is at most 255 octets and both components verify. The ECDSA
algorithms' signatures vary in length, and their private key is the canonical form of RFC 10073
§4 and nothing else. [docs/USAGE.md](docs/USAGE.md) describes each function, the sizes, and the
deployment and security notes that a caller should read first: this is a component for building
a module, not a module, and nothing here establishes FIPS compliance or validation.

`cli/compositecli` is a test program, which takes private keys on its input by design; its
line protocol is described at the top of `cli/src/main.rt`.

## Documentation

| Document | Contents |
|---|---|
| [docs/CLAIMS.md](docs/CLAIMS.md) | The [verification status](docs/CLAIMS.md#verification-status) in full, [how the proofs are put together](docs/CLAIMS.md#how-the-proofs-are-put-together), the [claims table](docs/CLAIMS.md#the-claims-table), and [what to trust](docs/CLAIMS.md#what-to-trust) |
| [docs/USAGE.md](docs/USAGE.md) | [The API](docs/USAGE.md#the-api) of each algorithm, the [deployment notes](docs/USAGE.md#deployment-notes) (key generation, signing randomness, timing) and the [security notes from RFC 10073 §9](docs/USAGE.md#security-notes-from-rfc-10073-9) |
| [docs/TESTING.md](docs/TESTING.md) | What [the tests](docs/TESTING.md#the-tests) check, with their counts, and the [planted bugs](docs/TESTING.md#planted-bugs): thirteen bugs, and whether the proof and each test suite caught them |
| [docs/REPRODUCING.md](docs/REPRODUCING.md) | Building Rattle's compiler, the pinned commits, the commands, and the measured times and hashes |
| [docs/DESIGN.md](docs/DESIGN.md) | RFC 10073, requirement by requirement, against the code and its contracts |
| [SOURCES.md](SOURCES.md) | The standards and test vectors cited and read, with their SHA-256 |
| [NOTICE](NOTICE) | Where included material comes from, and its licences |

## Layout

| Path | Contents |
|---|---|
| `composite_mldsa/src/combiner.rt` | What the algorithms share, private to the crate: Prefix and M' |
| `composite_mldsa/src/mldsa87_ed448.rt` | id-MLDSA87-Ed448-SHAKE256: the Label, the sizes, the three entry points, the helpers that compute ML-DSA's inputs, and the `assemble_*` functions |
| `composite_mldsa/src/mldsa65_ecdsa_p384.rt`, `mldsa87_ecdsa_p384.rt` | The ECDSA-P384 algorithms, the same way, with `private_key` too |
| `composite_mldsa/src/ecdsa_p384.rt` | Their ECDSA half, private to the crate: the ECPrivateKey's encoding and reading, and rattle-p384's public key, signature (as DER) and verification |
| `composite_mldsa/src/lib.rt` | The crate's root and `SignOutcome` |
| `composite_mldsa/specs/Lib.antt` | What the contracts cite: Prefix, M', the Labels, the ECPrivateKey, the outcome of signing and verification as functions of the components' results |
| `composite_mldsa/proofs/` | The answers that the default tactic leaves: the append loop's invariant and end, the long context's witnesses, and the ECDSA algorithms' witnesses for ML-DSA's outputs |
| `cli/` | The test driver: a proved program, whose verdict covers the executable that the tests run |
| `tests/` | The RFC vector, OpenSSL and protocol tests, and the planted bugs (`mutations.py`) |
| `docs/DESIGN.md` | RFC 10073, requirement by requirement, against the code |
| `docs/` | The rest of the documentation, listed above |

## Related projects

- [rattle-crypto](https://github.com/mikekelly/rattle-crypto): the index of these verified
  cryptography repositories.
- The components that this library builds on:
  [rattle-mldsa](https://github.com/mikekelly/rattle-mldsa) (ML-DSA),
  [rattle-ed448](https://github.com/mikekelly/rattle-ed448) (Ed448),
  [rattle-p384](https://github.com/mikekelly/rattle-p384) (P-384 and ECDSA),
  [rattle-sha2](https://github.com/mikekelly/rattle-sha2) (SHA-512) and
  [rattle-sha3](https://github.com/mikekelly/rattle-sha3) (SHAKE256).
- [rattle-mlkem](https://github.com/mikekelly/rattle-mlkem), and the hybrid key-exchange
  repositories [rattle-x25519mlkem768](https://github.com/mikekelly/rattle-x25519mlkem768) and
  [rattle-secp384r1mlkem1024](https://github.com/mikekelly/rattle-secp384r1mlkem1024), whose
  structure, driver and tests this repository follows.
- [Rattle](https://github.com/anthropics/rattle) itself, and its
  [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md).

## License

This repository is under the MIT License ([LICENSE](LICENSE)), except for material from other
projects, which keeps its own licence. [NOTICE](NOTICE) lists the sources.

- `MODULE.bazel` and `.bazelrc` copy some of Rattle's settings, and those keep Rattle's
  Apache-2.0 licence ([third_party/rattle/LICENSE.txt](third_party/rattle/LICENSE.txt)), as
  their headers say.
- `README.md`, `docs/DESIGN.md` and the other files under `docs/` cite RFC 10073, which is the
  IETF Trust's, with short quotations. Its test vectors are not included.
