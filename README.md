# rattle-composite-mldsa

The composite ML-DSA signatures of [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) in
[Rattle](https://github.com/anthropics/rattle): a signature that combines ML-DSA (FIPS 204) with
a traditional algorithm and is valid only if both components are. Three algorithms are built,
on one combiner:

| Algorithm | OID | Components | PH |
|---|---|---|---|
| **id-MLDSA87-Ed448-SHAKE256** | 1.3.6.1.5.5.7.6.51 | ML-DSA-87, Ed448 | SHAKE256, 64 octets |
| **id-MLDSA65-ECDSA-P384-SHA512** | 1.3.6.1.5.5.7.6.46 | ML-DSA-65, ECDSA P-384 with SHA-384 | SHA-512 |
| **id-MLDSA87-ECDSA-P384-SHA512** | 1.3.6.1.5.5.7.6.49 | ML-DSA-87, ECDSA P-384 with SHA-384 | SHA-512 |

The components come from other Rattle libraries:
[rattle-mldsa](https://github.com/mikekelly/rattle-mldsa)'s ML-DSA,
[rattle-ed448](https://github.com/mikekelly/rattle-ed448)'s Ed448,
[rattle-p384](https://github.com/mikekelly/rattle-p384)'s ECDSA (RFC 6979's deterministic k),
[rattle-sha3](https://github.com/mikekelly/rattle-sha3)'s SHAKE256 and
[rattle-sha2](https://github.com/mikekelly/rattle-sha2)'s SHA-512.

**Verification status.**

- **Proved, unconditionally** (AnTT, Rattle's proof assistant; no axioms): the message
  representative M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M), exactly, with rattle-sha3's twin
  of FIPS 202 for SHAKE256 and rattle-sha2's twin of HACL*'s specification of FIPS 180-4 for
  SHA-512; where each part of the keys and signatures lies, including the seed, verification
  key and signature that the code cuts out for ML-DSA, and the variable length of the ECDSA
  algorithms' signatures; the ECDSA private key's encoding (RFC 5915's ECPrivateKey), and that
  reading it gives back what writing it was given; the Ed448 and ECDSA parts, by rattle-ed448's
  and rattle-p384's specifications of their code; the outcomes; that a context longer than 255
  octets is refused; and that every failure leaves the signature all zero.
- **Proved given the components' hypotheses**, which they do not prove: that the Ed448 parts
  are those of rattle-ed448's twin of RFC 8032, given `EdwardsLaws` (RFC 8032's projective
  formulas compute the curve's group law); and that the ECDSA parts are those of rattle-p384's
  twin of FIPS 186-5 and RFC 6979, given `RcbLaws` (the complete RCB formulas compute P-384's
  group law). Reading rattle-p384's twin as SEC 1's scalar multiplication also takes its
  `GroupLaws`, and as the standards, that p and n are prime (see its README).
- **Tested only**: everything about ML-DSA's values. rattle-mldsa's public functions have no
  functional contract yet, so the contracts here say only that some ML-DSA key, signature and
  verdict of the right length are there; that they are what ML-DSA gave for the proved inputs,
  and that they are FIPS 204's, rests on reading one call each and on the tests: RFC 10073's own
  test vectors, a byte-for-byte comparison with the composites that OpenSSL 3.5's ML-DSA, Ed448
  and ECDSA make, and negative cases. That reading the ECDSA private key accepts nothing but the
  encoding of some key is read from its definition and tested, not proved.
- **Not claimed**: constant time, and the erasure of secrets.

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

For id-MLDSA87-Ed448-SHAKE256:

- The private key is mldsaSeed ‖ edSK, 32 + 57 octets (RFC 10073 §4.2): the caller's random
  bytes. `public_key` gives mldsaPK ‖ edPK, 2592 + 57 octets (§3.1, §4.1): ML-DSA-87's
  verification key from the seed (FIPS 204's ML-DSA.KeyGen_internal) and Ed448's public key.
- `sign` gives mldsaSig ‖ edSig, 4627 + 114 octets (§3.2, §4.3): ML-DSA-87 signs M' with the
  Label "COMPSIG-MLDSA87-Ed448-SHAKE256" as its context and `randomness` as rnd (32 fresh
  random bytes, as we recommend: FIPS 204's hedged signing; all zeros: its deterministic
  variant), and Ed448 signs M' with an empty Ed448 context. It returns `ContextTooLong` for a
  context longer than 255 octets, `MldsaFailed` if ML-DSA does not sign (its rejection loop
  runs out of attempts, or the key from the seed fails rattle-mldsa's key policy), and
  `TraditionalFailed` if Ed448 refuses, which it never does here (it refuses only a long
  context, and is given an empty one); each with the signature all zero.
- `verify` is true exactly when the context is at most 255 octets and both components verify
  (§3.3). A key or signature of another length cannot be passed: a caller that reads them from
  elsewhere checks their lengths first and treats another length as an invalid signature, as
  §3.3 step 2 says.

For the ECDSA-P384 algorithms (the sizes are ML-DSA-65's, then ML-DSA-87's):

- The private key is mldsaSeed ‖ tradSK, 32 + 64 octets (§4.2): tradSK is RFC 5915's
  ECPrivateKey of the ECDSA private key d, in DER, with secp384r1's OID and without the public
  key: `30 3E 02 01 01 04 30 ‖ d ‖ A0 07 06 05 2B 81 04 00 22`. `private_key` writes it from the
  seed and any 48 octets d: whether d is in [1, n − 1] is checked when the key is used.
  Reading it accepts exactly these octets, for any d, and refuses every other encoding. That
  is the canonical composite form that RFC 10073 §4 specifies, and deliberately nothing else:
  RFC 10073 §10.6 encourages lenient parsing of the traditional key, and RFC 5915 has the
  publicKey field and BER encodings, but this library accepts neither, so an ECPrivateKey from
  another tool may have to be converted first (docs/DESIGN.md).
- `public_key` gives mldsaPK ‖ tradPK, 1952 or 2592 + 97 octets, tradPK the uncompressed point
  04 ‖ x ‖ y, and false, with zeros, if tradSK is not an ECPrivateKey or its d is not in
  [1, n − 1].
- `sign` gives mldsaSig ‖ tradSig, tradSig the DER Ecdsa-Sig-Value of RFC 3279 §2.2.3 (8 to 104
  octets) of ECDSA's signature of M' with SHA-384 and RFC 6979's k: at most 3413 or 4731 octets
  (Appendix A), at the start of `signature`, with its length in `signature_length` and zeros
  after it. ML-DSA signs as above, with the algorithm's Label. The outcomes are as above, with
  `TraditionalFailed` if tradSK is refused or ECDSA fails (four candidates for k, rejected with
  a probability that rattle-p384's README bounds), each with the buffer zero and the length 0.
- `verify` takes a signature of any length: false, before M' is built, if its length is outside
  [3317, 3413] or [4635, 4731] (ML-DSA's signature and 8 to 104 octets of DER); false if the
  rest is not the DER encoding of a valid ECDSA signature (rattle-p384 decodes strictly: BER's
  other forms, and anything else, are rejected); true exactly when the context is at most 255
  octets and both components verify.
  ECDSA's signature (r, n − s) is as valid as (r, s) (see the security notes).

### Deployment notes

- **A component, not a module.** The functions are deterministic: the caller supplies the
  private key's bytes and ML-DSA's rnd, so the module that uses this library has to generate
  them. Separate documents ask different things of them:
  - FIPS 204 (§3.6.1, as rattle-mldsa's README reads it): the ML-DSA seed fresh from an
    approved random bit generator with a security strength of at least 192 bits for ML-DSA-65
    and 256 bits for ML-DSA-87. FIPS 204 §6
    also says that, but for testing, its internal key generation, which taking a seed amounts
    to, should not be offered to applications: the module draws the seed itself.
  - RFC 8032 §5.2.5: the Ed448 private key is 57 octets of cryptographically secure random
    data.
  - The ECDSA private key d: drawn uniformly from [1, n − 1] by an approved generator, as
    rattle-p384's README asks (FIPS 186-5's key-pair generation), and fresh for each new
    composite key pair, including when moving between the two ECDSA algorithms: the same d
    under id-MLDSA65-ECDSA-P384-SHA512 and id-MLDSA87-ECDSA-P384-SHA512 is key reuse.
  - RFC 10073 §10.2, guidance for FIPS certification that it says is not authoritative: there,
    the seed must be the direct output of a FIPS-approved DRBG.

  RFC 10073 forbids using either component key anywhere else, in another composite or on its
  own (§3.1, §9.3). FIPS 204 §3.6.3 asks for intermediate values to be destroyed, and nothing
  here erases anything: the code leaves copies of the seed, of Ed448's private key and of
  ECDSA's d in its stack frames, and its components leave theirs (rattle-mldsa the expanded
  signing key, rattle-p384 ECDSA's k, for two). So this library is a component for building a module, not a module; nothing here
  establishes FIPS compliance or validation.
- **Signing randomness: hedged, unless you choose otherwise.** RFC 10073 §3.2 calls
  ML-DSA.Sign, whose rnd is fresh from a random bit generator unless the optional deterministic
  variant sets it to zeros (FIPS 204, Algorithm 2). Pass 32 fresh random bytes as `randomness`
  for each signature, from an approved generator where FIPS 204 applies. Pass zeros only as a
  deliberate choice of FIPS 204's optional deterministic variant, in which a key signs the same
  M' the same way every time. The Ed448 half is deterministic in either case, as RFC 8032
  defines it, and so is the ECDSA half, whose k is RFC 6979's: neither needs randomness.
- **Constant time is not claimed**: Rattle makes no claim about timing. This crate's code builds
  M' and copies bytes, and branches on the context's length and on the components' results;
  the components describe their own code in their READMEs.
- **`compositecli` is a test program.** It takes private keys on its input by design.

### Security notes from RFC 10073 §9

These are the RFC's, in brief; read §9 itself before relying on a composite signature.

- **Unforgeability (§9.2.1, §9.2.2).** The composite is EUF-CMA if at least one component is
  and PH is collision resistant. Against quantum adversaries that rests on ML-DSA alone: if
  ML-DSA is broken, the composite is EUF-CMA only against classical adversaries. It is not
  SUF-CMA against quantum adversaries, and the RFC says that applications for which SUF-CMA
  matters should not use Composite ML-DSA. The ECDSA algorithms are not SUF-CMA even against
  classical adversaries: anyone can turn ECDSA's (r, s) into (r, n − s), which verifies too, so
  mldsaSig ‖ DER(r, n − s) is a second valid composite signature of the same message (§9.2.2
  names this case; `verify` accepts it, as FIPS 186-5's verification does, and the tests check
  that). With hedged ML-DSA and fresh, independent randomness, two signatures of one message
  will normally have different ML-DSA halves too. Do not use a signature's bytes as an
  identifier.
- **Non-separability (§9.2.3, §9.4).** Split into its components, a composite signature leaves
  a traditional signature (Ed448, or ECDSA with SHA-384) that verifies independently over M',
  which retains the composite Prefix and the algorithm-specific Label. The ML-DSA signature
  additionally requires the Label as its ML-DSA context. So the combiner gives weak
  non-separability, and a limited strong form for ML-DSA. Within
  X.509 the signed-over algorithm identifier adds to that, but this library signs and verifies
  raw byte strings and does no X.509 processing, so what its signatures give beyond that depends
  on the protocol around them. §9.4 suggests a guard in a standalone Ed448 or ECDSA verifier
  that refuses messages beginning with the Prefix; such a verifier cannot then verify an ordinary message
  that begins with it.
- **Key reuse and revocation (§9.3).** Never use a component key outside its composite: reuse
  opens stripping and cross-protocol attacks. A CA checking a composite key for revocation
  should check each component key on its own too.
- **Algorithm policy (§9.5).** A composite can stay acceptable after its traditional component
  is deprecated for use alone, so acceptance policy should name composite algorithms apart
  from their components.

## What is proved, and what is only tested

The library passes Rattle's proof check and declares no axioms, and so do its components. In
Rattle, contracts are proved of a library's MIR, and some checks run only on a whole program,
so a library's contracts count once a proved program uses them (the threat model's
["Unlinked libraries"](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md#known-holes)).
The test driver, `cli/compositecli`, is such a program. It calls every public function of the
three algorithms, and its verdict links it with `composite_mldsa`, rattle-mldsa, rattle-ed448,
rattle-p384, rattle-sha2 and rattle-sha3 into a whole program whose MIR is proved, with the libraries' contracts holding
at every call it makes, and has no undefined behavior for any input; its executable refines
that MIR, by Rattle's
[backend theorem](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/refinement/README.md),
under Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md):
every fair run of the executable corresponds to a fair run of the MIR, unless the process is
killed, and the program may still abort for lack of a resource such as stack. That executable
is the one that the tests run.

Each of an algorithm's three entry points that invoke ML-DSA (`public_key`, `sign` and
`verify`; the ECDSA algorithms also export `private_key`, which does not) makes one call into
it, on inputs that contracted
helpers compute (M', and the seed, verification key or signature cut from the caller's bytes),
and passes what it gave to a private function that does the rest, whose contract is exact in
terms of ML-DSA's outputs, as parameters; the public contracts bind those outputs by an
existential. Nothing rests on a `prove!`: in Rattle, a `prove!` is a hint for the generated
proof and no part of any theorem (the threat model's
["What isn't claimed"](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL_DETAILS.md#what-isnt-claimed)),
so what has to hold is in contracts.
[docs/DESIGN.md](docs/DESIGN.md) reads each requirement of RFC 10073 against the code and gives
the contracts.

| Claim | Status | Where |
|---|---|---|
| `combiner::message_representative(label, ctx, ph)` is `Prefix ++ label ++ [length ctx] ++ ctx ++ ph` (`specs.message_representative`), for a context of at most 255 octets; Prefix is the 32 octets of "CompositeAlgorithmSignatures2025" | **Proved** | `composite_mldsa/src/combiner.rt`, `composite_mldsa/specs/Lib.antt` |
| `representative(M, ctx)` is `specs.mprime_mldsa87_ed448 ctx M`: the Label's 30 octets and PH = `fips.shake256 M 64`, for a context of at most 255 octets; `mldsa_seed`, `mldsa_public` and `mldsa_signature` are the first 32, 2592 and 4627 octets of the private key, public key and signature | **Proved** (their contracts) | `composite_mldsa/src/mldsa87_ed448.rt` |
| The same for each ECDSA algorithm, with its 33-octet Label and PH = `sha2.sha512 M`, and 32, 1952 or 2592, and 3309 or 4627 octets; and the ECDSA private key and public key are the private key's last 64 octets and the public key's last 97 (`ecdsa_private`, `ecdsa_public`) | **Proved** (their contracts) | `composite_mldsa/src/mldsa65_ecdsa_p384.rt`, `mldsa87_ecdsa_p384.rt` |
| The calls into ML-DSA receive those helpers' results, and the Label as their context | **By inspection**, one call in each entry point, and by the tests: ML-DSA's functions have no functional contract that a theorem could relate to their inputs | the same |
| `assemble_public_key`, `assemble_signature`, `assemble_verdict`: the public key is vk ‖ Ed448's public key of the private key's last 57 octets; the outcome and signature are `specs.signed 4741 ok mldsaSig (Ed448's signature of M' with an empty context)`: `MldsaFailed` if ML-DSA failed, else `TraditionalFailed` if Ed448 refused, each with 4741 zeros, else `Signed` with mldsaSig ‖ edSig; the verdict is ML-DSA's and Ed448's | **Proved**, with rattle-ed448's specification of its code; the `twin` clauses, with its twin, given `EdwardsLaws` | `composite_mldsa/src/mldsa87_ed448.rt` |
| `public_key`, `sign` and `verify`: the same, for some ML-DSA outputs of the right lengths (an existential), with `ContextTooLong` and 4741 zeros, or false, for a context longer than 255 octets. They do not say that the existential values are ML-DSA's, nor that a valid signature verifies | **Proved**; the `twin` clauses given `EdwardsLaws` | the same |
| ECDSA's private key: `ecdsa_p384::encode(d)` is `specs.ec_private_key d`, `30 3E 02 01 01 04 30 ‖ d ‖ A0 07 06 05 2B 81 04 00 22`, and reading it back gives d (`ec_private_key_d (ec_private_key d) ≡ some d`); `ecdsa_p384::scalar(k)` is `specs.ec_private_key_d k`: d, the 48 octets after the first 7, exactly when the 16 others are those, else none | **Proved** | `composite_mldsa/src/ecdsa_p384.rt`, `composite_mldsa/specs/Lib.antt` |
| So `scalar` accepts only `encode`'s outputs: a 64-octet k with those 16 octets is `ec_private_key (take 48 (drop 7 k))` | **Read** from the definition, and tested (each of the 16 octets changed), not proved | the same |
| The ECDSA algorithms' `assemble_*` functions and entry points: the public key is vk ‖ ECDSA's public key of d, or false and zeros if tradSK is refused; the outcome, buffer and length are `specs.signed_der n ok mldsaSig (the DER of ECDSA's signature of M' with SHA-384, none if tradSK is refused or ECDSA fails)`: mldsaSig ‖ DER ‖ zeros and its length on `Signed`, else zeros and 0; the verdict is false for a signature whose length is outside [3317, 3413] or [4635, 4731], else ML-DSA's and the strict DER verification of the rest; all with ML-DSA's outputs existential in the entry points, as for Ed448 | **Proved**, with rattle-p384's specification of its code; the `twin` clauses, with its twin, given `RcbLaws` | `composite_mldsa/src/mldsa65_ecdsa_p384.rt`, `mldsa87_ecdsa_p384.rt`, `ecdsa_p384.rt` |
| `EdwardsLaws` and `RcbLaws`, on which every `twin` clause rests; `GroupLaws`, and p and n prime, on which reading rattle-p384's twin as the standards rests | **Not proved** (see rattle-ed448's and rattle-p384's READMEs) | rattle-ed448, rattle-p384 |
| All of `composite_mldsa` is `#[total]` but the algorithms' `public_key`, `sign` and `verify`, which are `#[partial]` and `#[never_panics]` as rattle-mldsa's are: no panic, every index in bounds, no overflow | **Proved** | `composite_mldsa/` |
| The test driver, linked with the libraries, is a whole program whose MIR has no undefined behavior for any input and never panics (`#![never_panics]`), and whose executable refines that MIR | **Proved**: the driver's verdict | `cli/` |
| ML-DSA's values are FIPS 204's, and reach the outputs unchanged | **Tested only** | `tests/` |
| The driver parses requests, prints answers, exits 2 at a malformed request and 1 at input that is not UTF-8 | **Tested only** | `tests/` |
| A failure leaves the signature all zero | **Proved**, and not tested: the driver prints only the outcome on a failure | |
| The code runs in constant time; secrets are erased | **Not claimed** | |

### The tests

All run on the verified driver, and all pass.

- `tests/vectors.py`, 55 checks: RFC 10073's test vectors for the three algorithms (Appendix E),
  read from a copy that you supply and checked against its pinned SHA-256 (see
  [SOURCES.md](SOURCES.md)). For id-MLDSA87-Ed448-SHAKE256 (19): the public key of its sk is its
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
- `tests/openssl.py`, 1,082 checks with 10 rounds (4,722 with 50): the composites assembled from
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
  - Each ECDSA algorithm, 33 checks a round and 70 more: ML-DSA-65 or ML-DSA-87 as above, and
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
    boundary contexts as above (32), and 38 checks on private keys: each of the 16 octets
    around d changed, d = 0 and d = n are refused by `public_key` (`invalid-private-key`) and
    by `sign` (`traditional-failed`), and d = n − 1 gives OpenSSL's public key and signature.
- `tests/protocol.py`: for the three algorithms, 249 distinct malformed requests (an empty field
  among them: no bytes are `-`) each stop the driver with exit status 2 after it has answered
  the request before; a line that is not UTF-8 stops it with status 1; 39 well-formed edge
  cases pass (keys of other lengths, and signatures that cannot be the algorithm's, among them
  ECDSA signatures one octet outside the possible lengths, answered `invalid`; `-` for no
  bytes; ECDSA's `privatekey`; upper-case hex; empty lines; a missing final newline).

Each suite fails unless it ran the number of checks that it should, and the OpenSSL test
refuses a number of rounds below 1.

**Planted bugs.** Each is an exact patch in `tests/mutations.py`, applied to the working tree
and reverted; its docstring gives the procedure. The tests ran on a build without proofs (a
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

## Building and testing

Rattle publishes no binaries, so build its compiler from source. Clone
[anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as
`../rattle`, check out commit `3237c1496`, and follow its
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md)
(an x86-64 Linux host with AVX2, rustup, GCC and GNU tools). In `../rattle/rattle`:

```sh
(cd ../antt && rustup target add x86_64-unknown-linux-musl)
./bootstrap.sh
```

It takes hours. Its build is reproducible, so `../rattle/rattle/build/rattle` should have
SHA-256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`. Bazel fetches
rattle-mldsa (at `f36032f`), rattle-ed448 (at `d924d6b`), rattle-p384 (at `17df049`),
rattle-sha2 (at `c8a2f37`) and rattle-sha3 (at `74185fa`) at the commits pinned in
`MODULE.bazel`; the root module's pins apply to the whole graph. rattle-p384 pins the same
rattle-sha2. rattle-ed448 pins the same rattle-sha3; rattle-mldsa pins an older one, `4a6ba8d`, so here
it builds, and its proofs are checked, with `74185fa` in place of the one that its own README's
results were measured with.

`MODULE.bazel` takes Rattle from that path, whatever is checked out there, so check it first:

```sh
git -C ../rattle rev-parse HEAD             # 3237c1496bb7566637d2bacf51c67d8c984d4e56
sha256sum ../rattle/rattle/build/rattle     # f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0
```

Then, with [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`:

```sh
bazel build //...   # exit 0: the proofs check, and the driver has its verdict
curl -sSLo /tmp/testvectors.json https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/f0627ab34acfe1aee0abce4bee91ed2b577eab76/src/testvectors.json
python3 -I tests/vectors.py bazel-bin/cli/compositecli /tmp/testvectors.json
python3 -I tests/openssl.py bazel-bin/cli/compositecli 10 1   # rounds, seed; needs OpenSSL 3.5 or later
python3 -I tests/protocol.py bazel-bin/cli/compositecli
```

From a clean output tree, that build took 3 min 42 s on 8 cores of this machine, most of it
checking the proofs of Rattle's standard library and of the components. Checking this crate's
own theorem takes about 84 s, and the driver's theorem and verdict about 18 s more. The driver
it builds has SHA-256 `3d7ca04ad64ba931cfe36dd7fdb09bdda82345517f6d71565b2e714cffeaa8cb` for
us, from a clean build of this Git-pinned configuration. The three test scripts take about 3 s
together, with 10 rounds. Settings for one machine, such as `--jobs`, go in an untracked `user.bazelrc`.

## What to trust

To believe the proved claims, read:

- the contracts in `composite_mldsa/src/` (`combiner.rt`, `ecdsa_p384.rt` and the three
  algorithms' modules), and the definitions they cite in `composite_mldsa/specs/Lib.antt`,
  against RFC 10073 ([docs/DESIGN.md](docs/DESIGN.md) is our reading), and RFC 5915 for the
  ECPrivateKey;
- rattle-sha3's twin of FIPS 202 (`fips202/specs/Fips202.antt`, `shake256`), and rattle-sha2's
  twin of HACL*'s specification of FIPS 180-4 (`fips180/specs/Sha2.antt`, `sha512`);
- what rattle-ed448's README asks you to read for its claims: for the `value` clauses, its
  specification of its code (`public_key_proj`, `sign_proj`, `verify_proj`); for the `twin`
  clauses, its twin of RFC 8032 and the statement of `EdwardsLaws`;
- what rattle-p384's README asks you to read for its claims: for the `value` clauses, its
  specification of its code (`public_key_rcb`, `sign_rcb`, `verify_der_rcb`); for the `twin`
  clauses, its P-384 and ECDSA twin (`public_key`, `sign`, `verify_der`, `der_of_raw`) and the
  statement of `RcbLaws`;
- the bodies of each algorithm's three entry points that invoke ML-DSA, a few lines that give it its inputs
  and pass its outputs on.

Nothing in `proofs/` needs reading, since AnTT checks it. Beyond that, the claims rest on
Rattle's [trusted base](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md),
which includes its front end, AnTT (with its built-in `nat` extension), and a model of x86 and
Linux, and on what the components claim, which their READMEs set out.

## Licences

This repository is under the MIT License ([LICENSE](LICENSE)), except for material from other
projects, which keeps its own licence. [NOTICE](NOTICE) lists the sources.

- `MODULE.bazel` and `.bazelrc` copy some of Rattle's settings, and those keep Rattle's
  Apache-2.0 licence ([third_party/rattle/LICENSE.txt](third_party/rattle/LICENSE.txt)), as
  their headers say.
- `README.md` and `docs/DESIGN.md` cite RFC 10073, which is the IETF Trust's, with short
  quotations. Its test vectors are not included.
