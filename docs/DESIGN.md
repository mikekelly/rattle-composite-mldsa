# Design: RFC 10073's composite ML-DSA, requirement by requirement

This document goes through what RFC 10073 asks of an implementation of its composite
signatures, for the three algorithms built here, id-MLDSA87-Ed448-SHAKE256,
id-MLDSA65-ECDSA-P384-SHA512 and id-MLDSA87-ECDSA-P384-SHA512, and says how `composite_mldsa/`
meets each requirement, and how sure that is: proved by a contract, read in the code (one call
in each entry point), or tested. It paraphrases the RFC, with section numbers, and quotes only
short phrases. The text read is RFC 10073 as published,
https://www.rfc-editor.org/rfc/rfc10073.txt, SHA-256
`f3c1a1e2499eec60c54a6334281b3341307214c41938230a65dbb711dafb43c0` (`SOURCES.md`); it is
Copyright (c) 2026 IETF Trust and the persons identified as the document authors. The sections
up to "Randomness and key reuse" are written for the Ed448 algorithm; the section on the ECDSA
algorithms after them says what differs.

The names below are those of `composite_mldsa/src/combiner.rt` (what the composite algorithms
share, private to the crate), `composite_mldsa/src/mldsa87_ed448.rt`,
`composite_mldsa/src/mldsa65_ecdsa_p384.rt` and `composite_mldsa/src/mldsa87_ecdsa_p384.rt`
(the algorithms), `composite_mldsa/src/ecdsa_p384.rt` (the ECDSA half that the last two share,
private to the crate) and `composite_mldsa/specs/Lib.antt` (what the contracts cite, as
`specs.NAME`). From rattle-ed448 they cite `public_key_proj`, `sign_proj` and `verify_proj`
(`ed448/specs/Api.antt` there), its specification of its code; `twin.public_key`, `twin.sign`
and `twin.verify` (`ed448spec/specs/Ed448.antt`), its twin of RFC 8032; and `EdwardsLaws`
(`ed448/lemmas/Twin.antt`), its group law, once a hypothesis and now a theorem there
(`edwards-laws`, `ed448/lemmas/Laws.antt`). From rattle-p384 they cite `public_key_rcb`,
`sign_rcb` and `verify_der_rcb` (`p384/specs/`), its specification of its code; `p384.public_key`,
`ecdsa.sign`, `ecdsa.verify_der` and `ecdsa.der_of_raw` (`p384spec/specs/`), its P-384 and
ECDSA twin; and `RcbLaws` (`p384/lemmas/Twin.antt`), likewise a theorem there now (`rcb-laws`,
`p384/lemmas/Laws.antt`). From rattle-sha3 they cite
`fips.shake256`, its twin of FIPS 202, and from rattle-sha2 `sha2.sha512`, its twin of HACL*'s
specification of FIPS 180-4.

## The shape of the code

Each of the three entry points that invoke ML-DSA makes its one call into ML-DSA-87, on inputs that contracted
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

each with an `affine` clause, the same with rattle-ed448's twin in place of its specification
of its code, and a `twin` clause, which is the `affine` one with `EdwardsLaws →` in front, as it
was stated while that was a hypothesis. The entry points have the same contracts with ML-DSA's
outputs bound by an existential, for example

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

rattle-ed448 (at `b549616`) proves, unconditionally, that its functions compute
`public_key_proj`, `sign_proj` and `verify_proj`: RFC 8032's procedures with the point
arithmetic as its code does it, in projective coordinates, and with SHAKE256 by rattle-sha3's
proved contracts, so FIPS 202's. It proves that those equal its twin of RFC 8032 (affine) given
`EdwardsLaws`: the formulas of RFC 8032 §5.2.4 compute the affine group law, completely, on
points of the curve. That was a hypothesis; it is now a theorem there (`edwards-laws`, from p
prime and d not a square), and each of its functions has an `affine` clause, its twin's answer
with no premise. Every contract here that mentions Ed448 has three clauses: `value`, with the
specification of its code; `affine`, with its twin, from rattle-ed448's `affine` clauses; and
`twin`, the `affine` one with the premise `EdwardsLaws`, kept word for word as it was stated
while that was a hypothesis, so that a caller citing it builds unchanged. All three hold for
every input. What rattle-ed448 leaves open, the order 4L of the curve's group, concerns how
RFC 8032 §5.2.7's verification equation, which its twin follows as written, relates to its
Appendix A's; nothing here rests on it.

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
  and `docs/USAGE.md` recommends the hedged variant, with fresh rnd for each signature.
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
be enforced by a function of its inputs: the deployment notes in `docs/USAGE.md` state it for callers,
with the security considerations of §9. Like rattle-mldsa, this library is a component for
building a module, not a module.

## The ECDSA algorithms: id-MLDSA65-ECDSA-P384-SHA512 and id-MLDSA87-ECDSA-P384-SHA512

They have the same shape as the Ed448 algorithm, on the same combiner, with these differences.

**§6: Label, PH, components.** The Labels are the 33 octets of
"COMPSIG-MLDSA65-ECDSA-P384-SHA512" and "COMPSIG-MLDSA87-ECDSA-P384-SHA512", PH is SHA-512
(`specs.mprime_mldsa65_ecdsa_p384 ctx m` is `message_representative label ctx (sha2.sha512 m)`,
proved of `representative` through rattle-sha2's contract for `sha512`), the ML-DSA parameter
sets are ML-DSA-65 and ML-DSA-87, and the traditional algorithm is ECDSA on secp384r1 with
ecdsa-with-SHA384: ECDSA hashes M' with SHA-384 itself, inside rattle-p384.

**§4.1: the public key** is mldsaPK ‖ tradPK, tradPK the uncompressed X9.62 point
04 ‖ x ‖ y, 97 octets: 1952 + 97 = 2049 and 2592 + 97 = 2689 octets (Appendix A).

**§4 and §4.2: the private key** is mldsaSeed ‖ tradSK. §4 says that tradSK is RFC 5915's
ECPrivateKey with the namedCurve parameter (the curve's OID) and without the publicKey field,
and that ASN.1 objects are DER on serialization. For P-384 that is one octet string of
64: SEQUENCE (30 3E) of the version, INTEGER 1 (02 01 01), the private key as an OCTET STRING
of 48 octets (04 30, then d, which RFC 5915 fixes at the order's length), and [0] (A0 07)
holding secp384r1's OID, 1.3.132.0.34 (06 05 2B 81 04 00 22). So the private key is 96 octets,
as Appendix A says. `specs.ec_private_key d` is that encoding; `private_key(seed, d, sk)` writes
seed ‖ it (proved), and `ecdsa_p384::encode`'s contract also states the round trip,
`ec_private_key_d (ec_private_key d) ≡ some d`.

Reading tradSK is strict: `ecdsa_p384::scalar`'s contract is `specs.ec_private_key_d`, which
gives d, the 48 octets after the first 7, exactly when all 16 other octets are those above
(`specs.ec_private_key_ok`), and none otherwise. The `canonical` clause proves the converse of
`encode`'s `parses` clause. On success the entire input is `ec_private_key d` for the d that
`scalar` wrote. This holds for any 48 octets d.

[Encoding.antt](../composite_mldsa/proofs/Encoding.antt) proves the same property of the
specification independently. For a list k of length 64, `ec_private_key-of-ok` matches the
first 7 octets against the head, splits the remaining 57 after 48, and uses `tail-of` to
identify the last 9 with the fixed tail. Rejoining gives `k ≡ ec_private_key (take 48 (drop 7 k))`.
Then `ec_private_key_d-some` shows that returning `some d` implies `k ≡ ec_private_key d`.
[Planted bug 14](TESTING.md#planted-bugs) checks this even when the code and the reader's
specification agree on the same omission.

The 64-octet type and these checks exclude the publicKey field, omitted parameters and
long-form lengths. When a key is used, rattle-p384 checks that d lies in [1, n − 1].
If tradSK is refused, `public_key` returns false with a zero public key. For a context of at
most 255 octets, `sign` then returns `TraditionalFailed` if ML-DSA signed or `MldsaFailed` if
it failed. As §4 assumes that components catch malformed material, we treat a key that cannot
be read like one that ECDSA refuses.

That policy is deliberately narrower than both RFCs allow a receiver. RFC 10073 §10.6
encourages implementations to be lenient when parsing the traditional component's key
material, and RFC 5915 says that conforming implementations always include the parameters
(§3), should include the publicKey field (§3), and should be prepared to receive BER as well
as DER (§4). RFC 10073's own requirements for the composite format (§4: the curve's OID
present, no publicKey, DER) settle the publicKey question for the composite, and we accept
only that canonical interchange form, the one that Appendix A's sizes and Appendix E's vectors
have. An ECPrivateKey from another tool, which commonly carries the publicKey field or comes in
another form, has to be converted first: to these 64 octets, or to d for `private_key`. In
exchange, a private key has one encoding here, and reading it is a check of 16 octets.

**§3.2: Sign.** ECDSA signs M' by FIPS 186-5 §6.4.1 with SHA-384 and RFC 6979's deterministic k
(HMAC-SHA-384), as rattle-p384 does (its README and SPEC-REVIEW list where it departs from
FIPS 186-5, such as taking the next candidate k on r = 0 or s = 0): RFC 10073 does not say how
k is chosen, and a deterministic k gives exact known answers and needs no generator. The
ECDSA signature is the DER Ecdsa-Sig-Value of RFC 3279 §2.2.3 (§4.3), of 8 to 104 octets,
since DER drops the integers' leading zeros; so the composite signature mldsaSig ‖ DER has a
length, at most 3309 + 104 = 3413 or 4627 + 104 = 4731 octets (Appendix A). `sign` writes it
to the start of a buffer of that maximum, the rest zero, and the length to `signature_length`:
`specs.signed_der` is `(Signed, msig ++ der ++ zeros, length msig + length der)`, and every
failure leaves the buffer zero and the length 0. rattle-p384's `sign` fails, after four
candidates for k, with a probability that its README bounds; that is `TraditionalFailed`.

**§3.3: Verify** takes the signature as a slice of any length. Step 2 rejects a signature that
cannot split into the components before M' is computed: so a length outside [3317, 3413] or
[4635, 4731], ML-DSA's 3309 or 4627 octets and the 8 to 104 of a DER signature, is invalid at
once (`specs.verify_outcome_der` has both bounds). Otherwise its first 3309 or 4627 octets are
ML-DSA's and the rest is ECDSA's, which rattle-p384's `verify_der` decodes strictly: only the DER
encoding of r and s is accepted, so BER's other encodings, malformed INTEGERs, other tags and
trailing octets are invalid. Within the length bounds, those checks come after M' and ML-DSA's
verification, inside the component, as §4's introduction assumes. It validates the public key (on
the curve, coordinates below p) before verifying. Like FIPS 186-5, it accepts (r, n − s) as
well as (r, s): ECDSA's malleability, which RFC 10073 §9.2.2 notes passes through to the
composite, and which the tests check.

**Proofs.** The contracts have the same two levels as for Ed448: a `value` clause by
rattle-p384's specification of its code (the complete RCB formulas in projective coordinates),
and an `affine` clause by its P-384 and ECDSA twin, both unconditional, with a `twin` clause
that is the `affine` one given `RcbLaws`, kept as it was. rattle-p384 (at `32cf158`) proves
`RcbLaws` (`rcb-laws`), and what reading its twin as the standards takes: `GroupLaws`
(`group-laws`: closure and associativity, so that its window is SEC 1's kP), and p and n prime
(`p-prime`, `n-prime`, for its inversions by Fermat's little theorem). ML-DSA's half is
existential, as for Ed448.

**Tests.** Appendix E's two ECDSA-P384 vectors: pk from sk, `privatekey` gives sk back, s and
sWithContext verify with their own contexts only and not over another message, and the
driver's own signatures verify; Appendix E does not say how its ECDSA k was made, so the
vectors' ECDSA halves cannot be reproduced byte for byte and are only verified, while the
driver's are the same for any rnd. OpenSSL 3.5.5's components, byte for byte:
ML-DSA-65 or ML-DSA-87 as for Ed448, and ECDSA with SHA-384 and `nonce-type:1` (RFC 6979)
from the ECPrivateKey; OpenSSL verifies each half, and the driver verifies a composite with
OpenSSL's randomized ECDSA. Rejected: each half corrupted or from another message, another
message or context, one octet more or less, ML-DSA's signature alone or shorter, the halves
swapped, the DER changed four ways (a long-form length, valid BER but not DER; a redundant
leading zero in r, invalid in BER too; tags 31 and 03, the wrong types), and composites with
a wrong Label or prefix, the length octet left out, PH = SHA-384, ML-DSA without the Label, or
ECDSA with SHA-512; the boundary contexts; and refused private keys (each of the 16 fixed
octets changed, d = 0, d = n), with d = n − 1 accepted.

## Not covered

- The other algorithms of RFC 10073 (RSA, P-256, P-521, brainpool, Ed25519), the X.509 and
  ASN.1 encodings of §5 and §7, and external pre-hashing (§10.5).
- Constant time, and the erasure of secrets: neither is claimed (`docs/CLAIMS.md`).
