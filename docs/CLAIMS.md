# Claims: what is proved, and what is only tested

The full statement of what this repository claims, with the status of each claim, and what to
read in order to believe the proved ones. The tests and the planted-bug record are in
[TESTING.md](TESTING.md); [DESIGN.md](DESIGN.md) reads each requirement of RFC 10073 against the
code.

## Verification status

- **Proved, unconditionally** (AnTT, Rattle's proof assistant; no axioms): the message
  representative M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M), exactly, with rattle-sha3's twin
  of FIPS 202 for SHAKE256 and rattle-sha2's twin of HACL*'s specification of FIPS 180-4 for
  SHA-512; where each part of the keys and signatures lies, including the seed, verification
  key and signature that the code cuts out for ML-DSA, and the variable length of the ECDSA
  algorithms' signatures; the ECDSA private key's encoding (RFC 5915's ECPrivateKey), and that
  reading it gives back what writing it was given; the Ed448 and ECDSA parts, both by
  rattle-ed448's and rattle-p384's specifications of their code and by their twins, of RFC 8032
  and of FIPS 186-5 with RFC 6979 (the `affine` clauses); the outcomes; that a context longer
  than 255 octets is refused; and that every failure leaves the signature all zero. The twins' group laws, which these rested on as hypotheses (`EdwardsLaws`,
  `RcbLaws`, and for reading rattle-p384's twin as SEC 1's scalar multiplication, `GroupLaws`
  and p and n prime), are theorems in rattle-ed448 and rattle-p384 at the commits used here.
- **Tested only**: everything about ML-DSA. rattle-mldsa's public functions have no functional
  contract yet, so the contracts here say only that some ML-DSA key, signature and verdict of
  the right length are there; that they are what ML-DSA gave for the proved inputs, and that
  they are FIPS 204's, rests on reading one call each and on the tests: RFC 10073's own test
  vectors, a byte-for-byte comparison with the composites that OpenSSL 3.5's ML-DSA, Ed448 and
  ECDSA make, and negative cases. That reading the ECDSA private key accepts nothing but the
  encoding of some key is read from its definition and tested, not proved.
- **Not claimed**: constant time, and the erasure of secrets.

## How the proofs are put together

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
[DESIGN.md](DESIGN.md) reads each requirement of RFC 10073 against the code and gives
the contracts.

## The claims table

| Claim | Status | Where |
|---|---|---|
| `combiner::message_representative(label, ctx, ph)` is `Prefix ++ label ++ [length ctx] ++ ctx ++ ph` (`specs.message_representative`), for a context of at most 255 octets; Prefix is the 32 octets of "CompositeAlgorithmSignatures2025" | **Proved** | `composite_mldsa/src/combiner.rt`, `composite_mldsa/specs/Lib.antt` |
| `representative(M, ctx)` is `specs.mprime_mldsa87_ed448 ctx M`: the Label's 30 octets and PH = `fips.shake256 M 64`, for a context of at most 255 octets; `mldsa_seed`, `mldsa_public` and `mldsa_signature` are the first 32, 2592 and 4627 octets of the private key, public key and signature | **Proved** (their contracts) | `composite_mldsa/src/mldsa87_ed448.rt` |
| The same for each ECDSA algorithm, with its 33-octet Label and PH = `sha2.sha512 M`, and 32, 1952 or 2592, and 3309 or 4627 octets; and the ECDSA private key and public key are the private key's last 64 octets and the public key's last 97 (`ecdsa_private`, `ecdsa_public`) | **Proved** (their contracts) | `composite_mldsa/src/mldsa65_ecdsa_p384.rt`, `mldsa87_ecdsa_p384.rt` |
| The calls into ML-DSA receive those helpers' results, and the Label as their context | **By inspection**, one call in each entry point, and by the tests: ML-DSA's functions have no functional contract that a theorem could relate to their inputs | the same |
| `assemble_public_key`, `assemble_signature`, `assemble_verdict`: the public key is vk ‖ Ed448's public key of the private key's last 57 octets; the outcome and signature are `specs.signed 4741 ok mldsaSig (Ed448's signature of M' with an empty context)`: `MldsaFailed` if ML-DSA failed, else `TraditionalFailed` if Ed448 refused, each with 4741 zeros, else `Signed` with mldsaSig ‖ edSig; the verdict is ML-DSA's and Ed448's | **Proved**, with rattle-ed448's specification of its code (the `value` clauses) and with its twin of RFC 8032 (the `affine` clauses, from rattle-ed448's `affine` clauses); the `twin` clauses, the `affine` ones with the premise `EdwardsLaws`, are kept as they were, and hold since rattle-ed448 proves it (`edwards-laws`) | `composite_mldsa/src/mldsa87_ed448.rt` |
| `public_key`, `sign` and `verify`: the same, for some ML-DSA outputs of the right lengths (an existential), with `ContextTooLong` and 4741 zeros, or false, for a context longer than 255 octets. They do not say that the existential values are ML-DSA's, nor that a valid signature verifies | **Proved**, the `value` and `affine` clauses (and the `twin` clauses, as above) | the same |
| ECDSA's private key: `ecdsa_p384::encode(d)` is `specs.ec_private_key d`, `30 3E 02 01 01 04 30 ‖ d ‖ A0 07 06 05 2B 81 04 00 22`, and reading it back gives d (`ec_private_key_d (ec_private_key d) ≡ some d`); `ecdsa_p384::scalar(k)` is `specs.ec_private_key_d k`: d, the 48 octets after the first 7, exactly when the 16 others are those, else none | **Proved** | `composite_mldsa/src/ecdsa_p384.rt`, `composite_mldsa/specs/Lib.antt` |
| So `scalar` accepts only `encode`'s outputs: a 64-octet k with those 16 octets is `ec_private_key (take 48 (drop 7 k))` | **Read** from the definition, and tested (each of the 16 octets changed), not proved | the same |
| The ECDSA algorithms' `assemble_*` functions and entry points: the public key is vk ‖ ECDSA's public key of d, or false and zeros if tradSK is refused; the outcome, buffer and length are `specs.signed_der n ok mldsaSig (the DER of ECDSA's signature of M' with SHA-384, none if tradSK is refused or ECDSA fails)`: mldsaSig ‖ DER ‖ zeros and its length on `Signed`, else zeros and 0; the verdict is false for a signature whose length is outside [3317, 3413] or [4635, 4731], else ML-DSA's and the strict DER verification of the rest; all with ML-DSA's outputs existential in the entry points, as for Ed448 | **Proved**, with rattle-p384's specification of its code (the `value` clauses) and with its P-384 and ECDSA twin (the `affine` clauses, from rattle-p384's `affine` clauses); the `twin` clauses, the `affine` ones with the premise `RcbLaws`, are kept as they were, and hold since rattle-p384 proves it (`rcb-laws`) | `composite_mldsa/src/mldsa65_ecdsa_p384.rt`, `mldsa87_ecdsa_p384.rt`, `ecdsa_p384.rt` |
| `EdwardsLaws` and `RcbLaws`, the `twin` clauses' premises and the step from the `value` clauses to the `affine` ones; `GroupLaws`, and p and n prime, on which reading rattle-p384's twin as the standards (its window as SEC 1's kP, its inversions) rests | **Proved** in the components, at the commits used here: `edwards-laws` (rattle-ed448 `b549616`, `ed448/lemmas/Laws.antt`); `rcb-laws`, `group-laws`, `p-prime`, `n-prime` (rattle-p384 `32cf158`, `p384/lemmas/Laws.antt`, `Assoc.antt`, `p384spec/lemmas/Primality.antt`). Left open there, and not used here: the order 4L of Ed448's curve group, which relates RFC 8032 §5.2.7's verification equation, the one that rattle-ed448's twin follows, to its Appendix A's | rattle-ed448, rattle-p384 (their `docs/CLAIMS.md`) |
| All of `composite_mldsa` is `#[total]` but the algorithms' `public_key`, `sign` and `verify`, which are `#[partial]` and `#[never_panics]` as rattle-mldsa's are: no panic, every index in bounds, no overflow | **Proved** | `composite_mldsa/` |
| The test driver, linked with the libraries, is a whole program whose MIR has no undefined behavior for any input and never panics (`#![never_panics]`), and whose executable refines that MIR | **Proved**: the driver's verdict | `cli/` |
| ML-DSA's values are FIPS 204's, and reach the outputs unchanged | **Tested only** | `tests/` |
| The driver parses requests, prints answers, exits 2 at a malformed request and 1 at input that is not UTF-8 | **Tested only** | `tests/` |
| A failure leaves the signature all zero | **Proved**, and not tested: the driver prints only the outcome on a failure | |
| The code runs in constant time; secrets are erased | **Not claimed** | |

## What to trust

To believe the proved claims, read:

- the contracts in `composite_mldsa/src/` (`combiner.rt`, `ecdsa_p384.rt` and the three
  algorithms' modules), and the definitions they cite in `composite_mldsa/specs/Lib.antt`,
  against RFC 10073 ([DESIGN.md](DESIGN.md) is our reading), and RFC 5915 for the
  ECPrivateKey;
- rattle-sha3's twin of FIPS 202 (`fips202/specs/Fips202.antt`, `shake256`), and rattle-sha2's
  twin of HACL*'s specification of FIPS 180-4 (`fips180/specs/Sha2.antt`, `sha512`);
- what rattle-ed448's claims ask you to read: for the `value` clauses, its specification of
  its code (`public_key_proj`, `sign_proj`, `verify_proj`); for the `affine` clauses, its twin
  of RFC 8032 (`public_key`, `sign`, `verify`), and nothing more, since `EdwardsLaws` is proved
  there;
- what rattle-p384's claims ask you to read: for the `value` clauses, its specification of its
  code (`public_key_rcb`, `sign_rcb`, `verify_der_rcb`); for the `affine` clauses, its P-384
  and ECDSA twin (`public_key`, `sign`, `verify_der`, `der_of_raw`), and nothing more, since
  `RcbLaws` and `GroupLaws` are proved there;
- the bodies of each algorithm's three entry points that invoke ML-DSA, a few lines that give it its inputs
  and pass its outputs on.

Nothing in `proofs/` needs reading, since AnTT checks it. Beyond that, the claims rest on
Rattle's [trusted base](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md),
which includes its front end, AnTT (with its built-in `nat` extension), and a model of x86 and
Linux, and on what the components claim, which their READMEs set out.
