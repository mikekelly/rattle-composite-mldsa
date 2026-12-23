# Using the library: API, deployment notes and security notes

The three algorithms' functions, what each returns, what a caller has to supply, and RFC 10073's
security considerations in brief. The [README](../README.md) has the signatures at a glance;
[CLAIMS.md](CLAIMS.md) says which of the statements below are proved and which are tested. In
short: what they say of ML-DSA's values (its key, its signature, its verdict) is tested only;
the rest, the Ed448 and ECDSA halves against their standards' twins included, is proved.

## The API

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

### id-MLDSA87-Ed448-SHAKE256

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

### The ECDSA-P384 algorithms

The sizes are ML-DSA-65's, then ML-DSA-87's.

- The private key is mldsaSeed ‖ tradSK, 32 + 64 octets (§4.2): tradSK is RFC 5915's
  ECPrivateKey of the ECDSA private key d, in DER, with secp384r1's OID and without the public
  key: `30 3E 02 01 01 04 30 ‖ d ‖ A0 07 06 05 2B 81 04 00 22`. `private_key` writes it from the
  seed and any 48 octets d: whether d is in [1, n − 1] is checked when the key is used.
  The reader is proved to accept exactly the writer's outputs. All 48 octets of d,
  including leading zeros, survive the round trip. Re-encoding the recovered d gives the
  original 64 octets of tradSK. This is the canonical composite form of RFC 10073 §4.
  RFC 10073 §10.6 encourages lenient parsing of the traditional key, and RFC 5915 has the
  publicKey field and BER encodings, but this library accepts neither, so an ECPrivateKey from
  another tool may have to be converted first ([DESIGN.md](DESIGN.md)).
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
  ECDSA's signature (r, n − s) is as valid as (r, s) (see the [security notes](#security-notes-from-rfc-10073-9)).

## Deployment notes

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

## Security notes from RFC 10073 §9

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
