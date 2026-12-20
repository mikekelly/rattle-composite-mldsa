# Design: RFC 10073's composite ML-DSA, requirement by requirement

This document goes through what RFC 10073 asks of an implementation of its composite
signatures, for the one algorithm built so far, id-MLDSA87-Ed448-SHAKE256, and says how
`composite_mldsa/` meets each requirement, and how sure that is: proved by a contract, read
in the code (one call in each entry point), or tested. It paraphrases the RFC, with section numbers, and quotes only
short phrases. The text read is RFC 10073 as published,
https://www.rfc-editor.org/rfc/rfc10073.txt, SHA-256
`f3c1a1e2499eec60c54a6334281b3341307214c41938230a65dbb711dafb43c0` (`SOURCES.md`); it is
Copyright (c) 2026 IETF Trust and the persons identified as the document authors.

The names below are those of `composite_mldsa/src/combiner.rt` (what the composite algorithms
share, private to the crate), `composite_mldsa/src/mldsa87_ed448.rt` (the algorithm) and
`composite_mldsa/specs/Lib.antt` (what the contracts cite, as `specs.NAME`). From rattle-ed448
they cite `public_key_proj`, `sign_proj` and `verify_proj` (`ed448/specs/Api.antt` there), its
specification of its code; `twin.public_key`, `twin.sign` and `twin.verify`
(`ed448spec/specs/Ed448.antt`), its twin of RFC 8032; and its hypothesis `EdwardsLaws`
(`ed448/lemmas/Twin.antt`). From rattle-sha3 they cite `fips.shake256`, its twin of FIPS 202.

## The shape of the code

Each of the three entry points makes its one call into ML-DSA-87, on inputs that contracted
helpers compute, and passes what it gave to a private function that does the rest:

```
public_key(sk, pk):
    seed = mldsa_seed(sk)                               -- ensures result ≡ take 32 sk
    generate_key_pair(seed, signing_key, vk)            -- rattle-mldsa: no functional contract
    assemble_public_key(vk, sk, pk)                     -- Ed448's public key, layout

sign(sk, M, ctx, rnd, s) -> SignOutcome:
    if |ctx| > 255: s = 0…0; ContextTooLong
    M' = representative(M, ctx)                         -- ensures result ≡ specs.mprime… ctx M
    seed = mldsa_seed(sk)
    ok = sign_from_seed(seed, M', Label, rnd, mldsaSig) -- rattle-mldsa
    assemble_signature(ok, mldsaSig, sk, M', s)         -- Ed448's signature, outcome, layout

verify(pk, M, ctx, s) -> bool:
    if |ctx| > 255: false
    M' = representative(M, ctx)
    ok = ml_dsa_87::verify(mldsa_public(pk), M', Label, mldsa_signature(s))
                                                        -- take 2592 pk, take 4627 s
    assemble_verdict(ok, pk, M', s)                     -- Ed448's verdict, conjunction
```

rattle-mldsa's public functions have no functional contract (they are proved safe and tested,
not proved to compute FIPS 204), so a contract can name what they gave only if it arrives as a
parameter. The `assemble_*` functions take ML-DSA's outputs as parameters, call rattle-ed448
(whose functions have functional contracts) and have exact contracts:

```
assemble_public_key  ensures pk.new ≡ vk ++ public_key_proj (drop 32 sk)
assemble_signature   ensures (result, s.new) ≡ specs.signed 4741 ok mldsaSig (sign_proj (drop 32 sk) M' [])
assemble_verdict     ensures result ≡ (ok && verify_proj (drop 2592 pk) M' [] (drop 4627 s))
```

each with a second clause, `twin`, which is the same with `EdwardsLaws →` in front
and rattle-ed448's twin in place of its specification of its code. The entry points have
the same contracts with ML-DSA's outputs bound by an existential, for example

```
sign ensures value { (mldsa_ok : Bool) × (mldsa_sig : List ℕ) × (length mldsa_sig ≡ 4627)
                     × ((result, signature.new)
                         ≡ specs.sign_outcome 4741 context mldsa_ok mldsa_sig
                             (sign_proj (drop 32 private_key) (specs.mprime_mldsa87_ed448 context message) [])) }
```

So the public contracts pin down M', the Ed448 half as a function of the inputs, the layout,
the outcome when the context is too long, and that every failure leaves the signature all zero;
for `verify`, that it is false when the context is too long or Ed448 rejects. They say nothing
of ML-DSA's values: not that its key comes from the seed, nor that its signature verifies, nor
whether it signed; so not that a valid signature verifies. That the existential values are what
ML-DSA wrote rests on the `assemble_*` contracts, where they are parameters, and on reading the
short bodies that pass them on. What ML-DSA is given is proved as far as a theorem can say it:
the contracts of `representative`, `mldsa_seed`, `mldsa_public` and `mldsa_signature` state M'
and the parts of the inputs, and that each call into ML-DSA receives those helpers' results, and
the Label, is by inspection of one call and by the tests. No `prove!` is used. Rattle's threat
model (`rattle/docs/THREAT_MODEL_DETAILS.md`, "What isn't claimed") says a `prove!` is a hint
for the generated proof and no part of any theorem, since only the untrusted generator turns it
into a goal; an earlier version of this crate stated these facts with `prove!`s.

### Two levels for Ed448

rattle-ed448 (at `d924d6b`) proves, unconditionally, that its functions compute
`public_key_proj`, `sign_proj` and `verify_proj`: RFC 8032's procedures with the point
arithmetic as its code does it, in projective coordinates, and with SHAKE256 by rattle-sha3's
proved contracts, so FIPS 202's. It proves that those equal its twin of RFC 8032 (affine) given
one hypothesis, `EdwardsLaws`: the formulas of RFC 8032 §5.2.4 compute the affine group law,
completely, on points of the curve. It does not prove the hypothesis. Every contract here that
mentions Ed448 has a `value` clause with the specification of its code, which holds
unconditionally, and a `twin` clause, which holds if `EdwardsLaws` does.

## RFC 10073 §2.2: Prefix, Label, ctx and M'

§2.2 builds the message representative as Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M), with Prefix
the ASCII octets of "CompositeAlgorithmSignatures2025", Label the algorithm's signature label
(§6), len(ctx) one unsigned octet, and PH(M) the algorithm's pre-hash of the message.

`combiner::message_representative(label, context, ph)` builds it, and its contract is
`result ≡ specs.message_representative label context ph`, which is
`prefix ++ label ++ [ length context ] ++ context ++ ph`, for a context of at most 255 octets
(its `requires`). `specs.prefix` is the 32 octets of the prefix; `combiner::PREFIX` is proved
equal to them by the same contract. For this algorithm `specs.mprime_mldsa87_ed448 ctx m` is
that with `specs.label_mldsa87_ed448`, the 30 octets of "COMPSIG-MLDSA87-Ed448-SHAKE256" (§6),
and `fips.shake256 m 64`: §6 gives PH as SHAKE256 with 64 octets of output, as Ed448ph uses
(RFC 8032). `representative(message, context)`, which `sign` and `verify` call, calls
rattle-sha3's `shake256` with a 64-octet output, whose contract is
`output.new ≡ fips.shake256 data (length output)`, and its own contract is
`result ≡ specs.mprime_mldsa87_ed448 context message`, for a context of at most 255 octets.
Planted bugs 1, 2 and 4 (a wrong Label, the length octet left out, PH of 32 octets) each fail
the build.

## RFC 10073 §3.1: key generation

§3.1 generates a composite key from a fresh 32-octet ML-DSA seed, expanded by ML-DSA's
KeyGen_internal (FIPS 204 Algorithm 6), and a fresh key of the traditional algorithm; the public
key is mldsaPK ‖ tradPK and the private key mldsaSeed ‖ tradSK (§4.1, §4.2). It forbids reusing
component keys anywhere else, and §3.1.1 allows other interfaces that give compatible keys.

The API is deterministic, like its components': the private key is the caller's 89 octets,
mldsaSeed ‖ edSK, which must be fresh. What that means differs by part and by document: FIPS 204
§3.6.1 (as rattle-mldsa's README reads it) asks for the seed from an approved random bit
generator of at least 256 bits of security strength for ML-DSA-87; RFC 8032 §5.2.5 asks for
edSK to be cryptographically secure random data; and RFC 10073 §10.2, as guidance for FIPS
certification only, asks for the seed to be the direct output of a FIPS-approved DRBG.
`public_key(sk, pk)` derives the public key: the contract says `pk.new ≡ vk ++ public_key_proj
(drop 32 sk)` for some vk of 2592 octets (by `assemble_public_key`, rattle-mldsa's verification
key from the seed). Tested: Appendix E's pk from its sk, and OpenSSL's components' public keys
from random private keys.

## RFC 10073 §3.2: Sign

- Step 1, a context longer than 255 octets is an error: `ContextTooLong`, with the signature all
  zero (the contract's `sign_outcome`).
- Step 2, M' (above).
- Step 3, the private key is split into the seed (its first 32 octets, `mldsa_seed`) and edSK
  (its last 57, in `assemble_signature`), and the ML-DSA key regenerated from the seed:
  rattle-mldsa's `sign_from_seed` expands the seed it is given and signs.
- Step 4, ML-DSA-87 signs M' with the Label as its context, and Ed448 signs M'. The RFC's note
  after the steps says that an EdDSA component's own context, if it has one, is not used, so
  Ed448 signs with an empty context (RFC 8032's Ed448 with context ""), and the contract states
  `sign_proj (drop 32 sk) M' []`. Planted bug 5, which gives Ed448 the Label, fails the build.
  ML-DSA.Sign (FIPS 204 Algorithm 2) draws its randomness rnd from a random bit generator, the
  hedged variant; FIPS 204 also allows the optional deterministic variant, rnd = 0. The RFC does
  not choose; this API takes rnd from the caller, as rattle-mldsa does, so either can be had,
  and the README recommends the hedged variant, with fresh rnd for each signature.
- Step 5, an error from either component is an error: `MldsaFailed` (rattle-mldsa's
  `SigningError`: its rejection loop ran out of attempts, or the expanded key fails its key
  policy) or `TraditionalFailed` (Ed448 refuses only a context longer than 255 octets, so never
  here), with the signature all zero. ML-DSA's failure is reported first.
- Step 6, the signature is mldsaSig ‖ edSig (§4.3), 4627 + 114 octets: proved, by
  `assemble_signature`'s contract and the public one. Planted bug 3 (the halves swapped) fails
  the build.

Tested: the driver's signatures equal, byte for byte, those that OpenSSL's ML-DSA-87 and Ed448
make from the same keys over the same M', with rnd zero and random; Appendix E's Ed448 halves are
reproduced exactly (its ML-DSA halves cannot be, since the appendix does not give their rnd).

## RFC 10073 §3.3: Verify

- Step 1, a context longer than 255 octets is an error. `verify` returns a Boolean, so it
  returns false: an interpretation, since an error and "Invalid signature" both reject.
- Step 2, the key and signature are split, and a component of the wrong length is invalid.
  Here the lengths are in the types (2649 and 4741 octets), so a caller checks them first; the
  test driver answers `invalid` for any other length, without a call.
- Step 3, M' (above).
- Step 4, the signature is valid exactly when both components verify: ML-DSA-87 over M' with the
  Label as its context, and Ed448 over M' with an empty context. Both are always checked; the
  RFC allows stopping at the first failure, since verification holds no secret. The contract is
  `result ≡ (|ctx| ≤ 255 && ok && verify_proj (drop 2592 pk) M' [] (drop 4627 s))`, with `ok`
  ML-DSA's verdict (existential in the public contract, a parameter in `assemble_verdict`'s).
  Planted bug 6, which passes `true` in place of ML-DSA's verdict, passes the proofs: the
  `assemble_*` contracts constrain how their parameters are used, but nothing can relate a
  parameter to what ML-DSA actually returned while ML-DSA has no functional contract. The tests
  catch it.

Tested: Appendix E's s and sWithContext verify with their contexts and not with each other's;
every negative case of `tests/openssl.py` (each half corrupted or from another message, another
message or context, truncated or extended signature, short key, halves in the other order, and
composites made with a wrong Label, prefix, length octet, PH length, ML-DSA context or Ed448
context) is rejected; a 256-octet context is rejected, also over the M' that a length octet
wrapped to 0 would give; and contexts of 0, 1, 254 and 255 octets, over the empty message and
another, give OpenSSL's composite, byte for byte, and verify.

## RFC 10073 §4: serialization

The public key is mldsaPK ‖ tradPK, the private key mldsaSeed ‖ tradSK, and the signature
mldsaSig ‖ tradSig, plain concatenations; for EdDSA the public key and signature are RFC 8032
§3's encodings and the private key the raw 57 octets (§4). The types fix each length (2649, 89
and 4741 octets); the contracts state where each part lies.

## Randomness and key reuse

§3.1 requires fresh component keys, never reused in another composite or alone (§9.3). FIPS 204
§3.6.1, as rattle-mldsa's README reads it, asks for ξ from an approved generator of at least 256
bits of security strength for ML-DSA-87, and, ideally, for hedged signing's rnd from one too;
RFC 8032 §5.2.5 asks for the Ed448 key to be cryptographically secure random data; and §10.2,
for FIPS certification, asks for the seed straight from a FIPS-approved DRBG. None of this can
be enforced by a function of its inputs: the README's deployment notes state it for callers,
with the security considerations of §9. Like rattle-mldsa, this library is a component for
building a module, not a module.

## What remains for the ECDSA algorithms

id-MLDSA65-ECDSA-P384-SHA512 and id-MLDSA87-ECDSA-P384-SHA512 (§6) use the same combiner and
specification functions (`message_representative`, `signed`, `sign_outcome`, `verify_outcome`,
which take the signature's size and the traditional result as parameters), with:

- PH = SHA-512 (rattle-sha2's proved `sha512`), and each Label;
- ECDSA over M' with SHA-384, from rattle-p384 when its ECDSA is published, with its contracts
  (and its hypotheses `RcbLaws` and `GroupLaws`) in place of Ed448's;
- an ECDSA signature that is DER (RFC 3279 §2.2.3) and so of variable length: the composite
  signature is at most 3309 + 104 = 3413 octets for ML-DSA-65 and 4627 + 104 = 4731 for
  ML-DSA-87 (Appendix A), and its API will take and give a length with the buffer;
- a private key that is ECPrivateKey (RFC 5915) without the public key, which for P-384 is 64
  octets of fixed DER around the 48-octet scalar: the code must parse and check that DER, and
  refuse anything else, which the RFC (§4.2's note) leaves to the component;
- a public key that is the uncompressed point, 97 octets.

The test plan is the same: Appendix E's vectors, OpenSSL's components (its ML-DSA and its
ECDSA with SHA-384), and the negative cases.

## Not covered

- The other algorithms of RFC 10073 (RSA, P-256, P-521, brainpool, Ed25519), the X.509 and
  ASN.1 encodings of §5 and §7, and external pre-hashing (§10.5).
- Constant time, and the erasure of secrets: neither is claimed (README).
