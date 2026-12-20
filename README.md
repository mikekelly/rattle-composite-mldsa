# rattle-composite-mldsa

The composite ML-DSA signatures of [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) in
[Rattle](https://github.com/anthropics/rattle): a signature that combines ML-DSA (FIPS 204) with
a traditional algorithm and is valid only if both components are. So far one algorithm is
built, **id-MLDSA87-Ed448-SHAKE256** (OID 1.3.6.1.5.5.7.6.51), on
[rattle-mldsa](https://github.com/mikekelly/rattle-mldsa)'s ML-DSA-87,
[rattle-ed448](https://github.com/mikekelly/rattle-ed448)'s Ed448 and
[rattle-sha3](https://github.com/mikekelly/rattle-sha3)'s SHAKE256. The two ECDSA P-384
algorithms will follow on the same combiner ([docs/DESIGN.md](docs/DESIGN.md#what-remains-for-the-ecdsa-algorithms)).

**Verification status.**

- **Proved, unconditionally** (AnTT, Rattle's proof assistant; no axioms): the message
  representative M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHAKE256(M, 64), exactly, with
  rattle-sha3's twin of FIPS 202 for SHAKE256; where each part of the keys and signatures lies,
  including the seed, verification key and signature that the code cuts out for ML-DSA; the Ed448
  parts, by rattle-ed448's specification of its code; the outcomes; that a context longer than
  255 octets is refused; and that every failure leaves the signature all zero.
- **Proved given rattle-ed448's hypothesis** `EdwardsLaws` (that RFC 8032's projective
  formulas compute the curve's group law), which it does not prove: that the Ed448 parts are
  those of its twin of RFC 8032.
- **Tested only**: everything about ML-DSA's values. rattle-mldsa's public functions have no
  functional contract yet, so the contracts here say only that some ML-DSA key, signature and
  verdict of the right length are there; that they are what ML-DSA gave for the proved inputs,
  and that they are FIPS 204's, rests on reading one call each and on the tests: RFC 10073's own
  test vector, a byte-for-byte comparison with the composite that OpenSSL 3.5's ML-DSA-87 and
  Ed448 make, and negative cases.
- **Not claimed**: constant time, and the erasure of secrets.

```rust
// composite_mldsa::mldsa87_ed448
pub fn public_key(private_key: &[u8; 89], public: &mut [u8; 2649])
pub fn sign(private_key: &[u8; 89], message: &[u8], context: &[u8], randomness: [u8; 32],
            signature: &mut [u8; 4741]) -> SignOutcome
pub fn verify(public: &[u8; 2649], message: &[u8], context: &[u8], signature: &[u8; 4741]) -> bool
// composite_mldsa
pub enum SignOutcome { Signed, ContextTooLong, MldsaFailed, TraditionalFailed }
```

- The private key is mldsaSeed ‖ edSK, 32 + 57 octets (RFC 10073 §4.2): the caller's random
  bytes. `public_key` gives mldsaPK ‖ edPK, 2592 + 57 octets (§3.1, §4.1): ML-DSA-87's
  verification key from the seed (FIPS 204's ML-DSA.KeyGen_internal) and Ed448's public key.
- `sign` gives mldsaSig ‖ edSig, 4627 + 114 octets (§3.2, §4.3): ML-DSA-87 signs M' with the
  Label "COMPSIG-MLDSA87-Ed448-SHAKE256" as its context and `randomness` as rnd (32 fresh
  random bytes, as we recommend: FIPS 204's hedged signing; all zeros: its deterministic
  variant), and Ed448 signs M' with an empty Ed448 context. It returns `ContextTooLong` for a context longer than 255 octets,
  `MldsaFailed` if ML-DSA does not sign (its rejection loop runs out of attempts, or the key
  from the seed fails rattle-mldsa's key policy), and `TraditionalFailed` if Ed448 refuses,
  which it never does here (it refuses only a long context, and is given an empty one); each
  with the signature all zero.
- `verify` is true exactly when the context is at most 255 octets and both components verify
  (§3.3). A key or signature of another length cannot be passed: a caller that reads them from
  elsewhere checks their lengths first and treats another length as an invalid signature, as
  §3.3 step 2 says.

### Deployment notes

- **A component, not a module.** The functions are deterministic: the caller supplies the
  private key's bytes and ML-DSA's rnd, so the module that uses this library has to generate
  them. Separate documents ask different things of them:
  - FIPS 204 (§3.6.1, as rattle-mldsa's README reads it): the ML-DSA-87 seed fresh from an
    approved random bit generator with a security strength of at least 256 bits. FIPS 204 §6
    also says that, but for testing, its internal key generation, which taking a seed amounts
    to, should not be offered to applications: the module draws the seed itself.
  - RFC 8032 §5.2.5: the Ed448 private key is 57 octets of cryptographically secure random
    data.
  - RFC 10073 §10.2, guidance for FIPS certification that it says is not authoritative: there,
    the seed must be the direct output of a FIPS-approved DRBG.

  RFC 10073 forbids using either component key anywhere else, in another composite or on its
  own (§3.1, §9.3). FIPS 204 §3.6.3 asks for intermediate values to be destroyed, and nothing
  here erases anything: the code leaves copies of the seed and of Ed448's private key in its
  stack frames, and its components leave theirs (rattle-mldsa the expanded signing key, for
  one). So this library is a component for building a module, not a module; nothing here
  establishes FIPS compliance or validation.
- **Signing randomness: hedged, unless you choose otherwise.** RFC 10073 §3.2 calls
  ML-DSA.Sign, whose rnd is fresh from a random bit generator unless the optional deterministic
  variant sets it to zeros (FIPS 204, Algorithm 2). Pass 32 fresh random bytes as `randomness`
  for each signature, from an approved generator where FIPS 204 applies. Pass zeros only as a
  deliberate choice of FIPS 204's optional deterministic variant, in which a key signs the same
  M' the same way every time. The Ed448 half is deterministic in either case, as RFC 8032
  defines it.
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
  matters should not use Composite ML-DSA.
- **Non-separability (§9.2.3, §9.4).** Split into its components, a composite signature leaves
  an Ed448 signature that verifies on its own, over M', whose Prefix is the only evidence that
  it came from a composite; the ML-DSA half does not verify without the Label as its context.
  So the combiner gives weak non-separability, and a limited strong form for ML-DSA. Within
  X.509 the signed-over algorithm identifier adds to that, but this library signs and verifies
  raw byte strings and does no X.509 processing, so what its signatures give beyond that depends
  on the protocol around them. §9.4 suggests a guard in a standalone Ed448 verifier that refuses
  messages beginning with the Prefix; such a verifier cannot then verify an ordinary message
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
The test driver, `cli/compositecli`, is such a program. It calls each of the three entry points
of `composite_mldsa`, and its verdict links it with `composite_mldsa`, rattle-mldsa, rattle-ed448
and rattle-sha3 into a whole program whose MIR is proved, with the libraries' contracts holding
at every call it makes, and has no undefined behavior for any input; its executable refines
that MIR, by Rattle's
[backend theorem](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/refinement/README.md),
under Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md):
every fair run of the executable corresponds to a fair run of the MIR, unless the process is
killed, and the program may still abort for lack of a resource such as stack. That executable
is the one that the tests run.

Each of the three entry points makes its one call into ML-DSA-87, on inputs that contracted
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
| The calls into ML-DSA receive those helpers' results, and the Label as their context | **By inspection**, one call in each entry point, and by the tests: ML-DSA's functions have no functional contract that a theorem could relate to their inputs | the same |
| `assemble_public_key`, `assemble_signature`, `assemble_verdict`: the public key is vk ‖ Ed448's public key of the private key's last 57 octets; the outcome and signature are `specs.signed 4741 ok mldsaSig (Ed448's signature of M' with an empty context)`: `MldsaFailed` if ML-DSA failed, else `TraditionalFailed` if Ed448 refused, each with 4741 zeros, else `Signed` with mldsaSig ‖ edSig; the verdict is ML-DSA's and Ed448's | **Proved**, with rattle-ed448's specification of its code; the `twin` clauses, with its twin, given `EdwardsLaws` | `composite_mldsa/src/mldsa87_ed448.rt` |
| `public_key`, `sign` and `verify`: the same, for some ML-DSA outputs of the right lengths (an existential), with `ContextTooLong` and 4741 zeros, or false, for a context longer than 255 octets. They do not say that the existential values are ML-DSA's, nor that a valid signature verifies | **Proved**; the `twin` clauses given `EdwardsLaws` | the same |
| `EdwardsLaws`, on which every `twin` clause rests | **Not proved** (see rattle-ed448's README) | rattle-ed448 |
| All of `composite_mldsa` is `#[total]` but the three entry points, which are `#[partial]` and `#[never_panics]` as rattle-mldsa's are: no panic, every index in bounds, no overflow | **Proved** | `composite_mldsa/` |
| The test driver, linked with the libraries, is a whole program whose MIR has no undefined behavior for any input and never panics (`#![never_panics]`), and whose executable refines that MIR | **Proved**: the driver's verdict | `cli/` |
| ML-DSA's values are FIPS 204's, and reach the outputs unchanged | **Tested only** | `tests/` |
| The driver parses requests, prints answers, exits 2 at a malformed request and 1 at input that is not UTF-8 | **Tested only** | `tests/` |
| A failure leaves the signature all zero | **Proved**, and not tested: the driver prints only the outcome on a failure | |
| The code runs in constant time; secrets are erased | **Not claimed** | |

### The tests

All run on the verified driver, and all pass.

- `tests/vectors.py`, 19 checks: RFC 10073's test vector for id-MLDSA87-Ed448-SHAKE256
  (Appendix E), read from a copy that you supply and checked against its pinned SHA-256 (see
  [SOURCES.md](SOURCES.md)): the public key of its sk is its pk; its s and sWithContext verify
  with their contexts and not with each other's, nor over another message; and the driver's
  signatures with each context, with rnd zero and random, verify with their own context only and
  have the vector's Ed448 half, byte for byte. Their ML-DSA halves cannot be compared with the
  vector's, since Appendix E does not give the rnd that made it. The reader checks that the
  file has the 21 cases, the message and the context that the appendix describes.
- `tests/openssl.py`, 282 checks: 25 in each of 10 rounds (1,282 with 50), and 32 at the
  boundary contexts. It assembles the composite from OpenSSL 3.5.5's ML-DSA-87 (key from the
  seed, signing M' with the Label as its context, rnd by `hextest-entropy` or
  `deterministic:1`) and Ed448, with M' by Python's hashlib. In each round, on a random private
  key, message and context: the driver's public key and signature equal OpenSSL's, byte for
  byte; OpenSSL verifies each half of the driver's signature; and the driver rejects 17 altered
  signatures: each half corrupted, each half from another message's signature, another message,
  another context, the signature one byte short or long, the key one byte short, the halves'
  bytes in the other order, and composites that OpenSSL's components make with a wrong Label, a
  wrong prefix, the length octet left out, PH of 32 octets, ML-DSA without the Label, and Ed448
  with the Label as its context. A context of 256 octets gives `context-too-long` from signing
  and `invalid` from verification, also for a composite over the M' whose length octet would
  wrap to 0. Then contexts of 0, 1, 254 and 255 octets, each over the empty message and another,
  each with rnd zero and random: the driver's signature equals OpenSSL's, byte for byte, and
  verifies.
- `tests/protocol.py`: 72 distinct malformed requests (an empty field among them: no bytes are
  `-`) each stop the driver with exit status 2 after it has answered the request before; a line
  that is not UTF-8 stops it with status 1; 11 well-formed edge cases pass (keys and signatures
  of other lengths answered `invalid`, `-` for no bytes, upper-case hex, empty lines, a missing
  final newline).

Each suite fails unless it ran the number of checks that it should, and the OpenSSL test
refuses a number of rounds below 1.

**Planted bugs.** Each is an exact patch in `tests/mutations.py`, applied to the working tree
and reverted; its docstring gives the procedure. The tests ran on a build without proofs (a
temporary, uncommitted `proved = False`), the OpenSSL test with 10 rounds and seed 1.

| Bug | Proof (`bazel build //composite_mldsa //cli:compositecli`) | Vectors (19) | OpenSSL (282) |
|---|---|---|---|
| 1. The Label's last octet changed ("…SHAKE257") | **Fails**: `representative`'s contract | 13 pass | 226 pass |
| 2. The context's length octet left out of M' | **Fails**: `message_representative`'s contract | 13 pass | 226 pass |
| 3. The signature's halves swapped (edSig ‖ mldsaSig) | **Fails**: `assemble_signature`'s contract, and its `twin` clause | 11 pass | 210 pass |
| 4. PH of 32 octets | **Fails**: `representative`'s contract | 13 pass | 226 pass |
| 5. Ed448 given the Label as its context | **Fails**: `assemble_signature`'s contract, and its `twin` clause | 11 pass | 220 pass |
| 6. `verify` passes `true` for ML-DSA's verdict | **Passes**: no contract can name that verdict while ML-DSA has no functional contract | all pass | 252 pass |
| 7. `verify` without its check that the context is at most 255 octets | **Fails**: `representative`'s `requires`, and `verify`'s contract and its `twin` clause | all pass | 272 pass (the composites over the wrapped M') |
| 8. The driver without its check that a field has the right length | **Fails**: under `#![never_panics]`, `text-unhex_array`'s goal that `copy_from_slice` cannot panic | (not run) | (not run) |
| 9. `sign` refusing a context of 255 octets | **Fails**: `sign`'s contract, and its `twin` clause | all pass | 274 pass (the boundary contexts of 255 octets) |

## Layout

| Path | Contents |
|---|---|
| `composite_mldsa/src/combiner.rt` | What the algorithms share, private to the crate: Prefix and M' |
| `composite_mldsa/src/mldsa87_ed448.rt` | id-MLDSA87-Ed448-SHAKE256: the Label, the sizes, the three entry points, the helpers that compute ML-DSA's inputs, and the `assemble_*` functions |
| `composite_mldsa/src/lib.rt` | The crate's root and `SignOutcome` |
| `composite_mldsa/specs/Lib.antt` | What the contracts cite: Prefix, M', the Label, the outcome of signing and verification as functions of the components' results |
| `composite_mldsa/proofs/` | The answers that the default tactic leaves: the append loop's invariant and end, and the long context's witnesses |
| `cli/` | The test driver: a proved program, whose verdict covers the executable that the tests run |
| `tests/` | The RFC vector, OpenSSL and protocol tests, and the planted bugs (`mutations.py`) |
| `docs/DESIGN.md` | RFC 10073, requirement by requirement, against the code; and what remains for ECDSA |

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
rattle-mldsa (at `f36032f`), rattle-ed448 (at `d924d6b`) and rattle-sha3 (at `74185fa`) at the
commits pinned in `MODULE.bazel`; the root module's pin of rattle-sha3 applies to the whole
graph. rattle-ed448 pins the same rattle-sha3; rattle-mldsa pins an older one, `4a6ba8d`, so here
it builds, and its proofs are checked, with `74185fa` in place of the one that its own README's
results were measured with.

`MODULE.bazel` takes Rattle from that path, whatever is checked out there, so check it first:

```sh
git -C ../rattle rev-parse HEAD             # 3237c1496bb7566637d2bacf51c67d8c984d4e56
sha256sum ../rattle/rattle/build/rattle     # f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0
```

Then, with [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`:

```sh
bazel build //composite_mldsa //cli:compositecli   # exit 0: the proofs check, and the driver has its verdict
curl -sSLo /tmp/testvectors.json https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/f0627ab34acfe1aee0abce4bee91ed2b577eab76/src/testvectors.json
python3 -I tests/vectors.py bazel-bin/cli/compositecli /tmp/testvectors.json
python3 -I tests/openssl.py bazel-bin/cli/compositecli 10 1   # rounds, seed; needs OpenSSL 3.5 or later
python3 -I tests/protocol.py bazel-bin/cli/compositecli
```

From a clean output tree, that build took 3 min 19 s on 8 cores of this machine, most of it
checking the proofs of Rattle's standard library and of the components. Checking this crate's
own theorem takes about 28 s, and the driver's theorem and verdict about 7 s more. The driver it
builds has SHA-256 `663eeda612e646cad626c8651adb7251ce21eaa64967ae7bfe76e76b0e01a0a6` for us,
from a clean build of this Git-pinned configuration. The three test scripts take about a second
together. Settings for one machine, such as `--jobs`, go in an untracked `user.bazelrc`.

## What to trust

To believe the proved claims, read:

- the contracts in `composite_mldsa/src/combiner.rt` and `composite_mldsa/src/mldsa87_ed448.rt`,
  and the definitions they cite in `composite_mldsa/specs/Lib.antt`, against RFC 10073
  ([docs/DESIGN.md](docs/DESIGN.md) is our reading);
- rattle-sha3's twin of FIPS 202 (`fips202/specs/Fips202.antt`, `shake256`);
- what rattle-ed448's README asks you to read for its claims: for the `value` clauses, its
  specification of its code (`public_key_proj`, `sign_proj`, `verify_proj`); for the `twin`
  clauses, its twin of RFC 8032 and the statement of `EdwardsLaws`;
- the bodies of the three entry points, a few lines that give ML-DSA its inputs and pass its
  outputs on.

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
