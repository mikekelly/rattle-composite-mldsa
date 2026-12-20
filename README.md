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
  rattle-sha3's twin of FIPS 202 for SHAKE256; where each part of the keys and signatures lies;
  the Ed448 parts, by rattle-ed448's specification of its code; the outcomes; that a context
  longer than 255 octets is refused; and that every failure leaves the signature all zero.
- **Proved given rattle-ed448's hypothesis** `EdwardsLaws` (that RFC 8032's projective
  formulas compute the curve's group law), which it does not prove: that the Ed448 parts are
  those of its twin of RFC 8032.
- **Tested only**: everything about ML-DSA's values. rattle-mldsa's public functions have no
  functional contract yet, so the contracts here say only that some ML-DSA key, signature and
  verdict of the right length are there; that they are what ML-DSA gave, and that they are FIPS
  204's, rests on reading a few lines and on the tests: RFC 10073's own test vector, a
  byte-for-byte comparison with the composite that OpenSSL 3.5's ML-DSA-87 and Ed448 make, and
  negative cases.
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
  Label "COMPSIG-MLDSA87-Ed448-SHAKE256" as its context and `randomness` as rnd (all zeros:
  FIPS 204's deterministic variant; fresh random bytes: the hedged one), and Ed448 signs M'
  with an empty Ed448 context. It returns `ContextTooLong` for a context longer than 255 octets,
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
  private key's bytes and ML-DSA's rnd. RFC 10073 §3.1 requires fresh component keys, never
  reused in another composite or on their own (§9.3), and §10.2 asks for the ML-DSA seed straight
  from a FIPS-approved DRBG; FIPS 204 §3.6.1 asks for an approved generator of at least 256 bits
  of security strength for ML-DSA-87; RFC 8032 §5.2.5 asks for the Ed448 key to be
  cryptographically secure random data. FIPS 204 §3.6.3 asks for intermediate values to be
  destroyed, and nothing here erases anything: the code leaves copies of the seed and of
  Ed448's private key in its stack frames, and its components leave theirs (rattle-mldsa the
  expanded signing key, for one).
  So this library is a component for building a module, not a module; nothing here establishes
  FIPS compliance or validation.
- **Signing randomness.** RFC 10073 calls ML-DSA.Sign, which FIPS 204 defines with fresh
  randomness (hedged), and FIPS 204 allows the deterministic variant too. Pass fresh random
  bytes as `randomness` for the hedged variant, or zeros for the deterministic one.
- **Constant time is not claimed**: Rattle makes no claim about timing. This crate's code builds
  M' and copies bytes, and branches on the context's length and on the components' results;
  the components describe their own code in their READMEs.
- **`compositecli` is a test program.** It takes private keys on its input by design.

## What is proved, and what is only tested

The library passes Rattle's proof check and declares no axioms, and so do its components. In
Rattle, contracts are proved of a library's MIR, and some checks run only on a whole program,
so a library's contracts count once a proved program uses them (the threat model's
["Unlinked libraries"](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md#known-holes)).
The test driver, `cli/compositecli`, is such a program. It calls every public function of
`composite_mldsa`, and its verdict links it with `composite_mldsa`, rattle-mldsa, rattle-ed448
and rattle-sha3 into a whole program whose MIR is proved, with the libraries' contracts holding
at every call it makes, and has no undefined behavior for any input; its executable refines
that MIR, by Rattle's
[backend theorem](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/refinement/README.md),
under Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md):
every fair run of the executable corresponds to a fair run of the MIR, unless the process is
killed, and the program may still abort for lack of a resource such as stack. That executable
is the one that the tests run.

Each public function makes its one call into ML-DSA-87 and passes what it gave to a private
function that does the rest, whose contract is exact in terms of ML-DSA's outputs, as
parameters; the public contracts bind those outputs by an existential.
[docs/DESIGN.md](docs/DESIGN.md) reads each requirement of RFC 10073 against the code and gives
the contracts.

| Claim | Status | Where |
|---|---|---|
| `combiner::message_representative(label, ctx, ph)` is `Prefix ++ label ++ [length ctx] ++ ctx ++ ph` (`specs.message_representative`), for a context of at most 255 octets; Prefix is the 32 octets of "CompositeAlgorithmSignatures2025" | **Proved** | `composite_mldsa/src/combiner.rt`, `composite_mldsa/specs/Lib.antt` |
| In `sign` and `verify`, the local M' is `specs.mprime_mldsa87_ed448 ctx M`: the Label's 30 octets and PH = `fips.shake256 M 64`; and the seed, verification key and ML-DSA signature given to ML-DSA are the intended parts of the inputs | **Proved**, by `prove!`s (checked, not part of the contracts). That the calls receive those values is by inspection of the short bodies, and by the tests | `composite_mldsa/src/mldsa87_ed448.rt` |
| `assemble_public_key`, `assemble_signature`, `assemble_verdict`: the public key is vk ‖ Ed448's public key of the private key's last 57 octets; the outcome and signature are `specs.signed 4741 ok mldsaSig (Ed448's signature of M' with an empty context)`: `MldsaFailed` if ML-DSA failed, else `TraditionalFailed` if Ed448 refused, each with 4741 zeros, else `Signed` with mldsaSig ‖ edSig; the verdict is ML-DSA's and Ed448's | **Proved**, with rattle-ed448's specification of its code; the `twin` clauses, with its twin, given `EdwardsLaws` | `composite_mldsa/src/mldsa87_ed448.rt` |
| `public_key`, `sign` and `verify`: the same, for some ML-DSA outputs of the right lengths (an existential), with `ContextTooLong` and 4741 zeros, or false, for a context longer than 255 octets. They do not say that the existential values are ML-DSA's, nor that a valid signature verifies | **Proved**; the `twin` clauses given `EdwardsLaws` | the same |
| `EdwardsLaws`, on which every `twin` clause rests | **Not proved** (see rattle-ed448's README) | rattle-ed448 |
| All of `composite_mldsa` is `#[total]` but the three public functions, which are `#[partial]` and `#[never_panics]` as rattle-mldsa's are: no panic, every index in bounds, no overflow | **Proved** | `composite_mldsa/` |
| The test driver, linked with the libraries, is a whole program whose MIR has no undefined behavior for any input and never panics (`#![never_panics]`), and whose executable refines that MIR | **Proved**: the driver's verdict | `cli/` |
| ML-DSA's values are FIPS 204's, and reach the outputs unchanged | **Tested only** | `tests/` |
| The driver parses requests, prints answers, exits 2 at a malformed request and 1 at input that is not UTF-8 | **Tested only** | `tests/` |
| A failure leaves the signature all zero | **Proved**, and not tested: the driver prints only the outcome on a failure | |
| The code runs in constant time; secrets are erased | **Not claimed** | |

### The tests

All run on the verified driver, and all pass.

- `tests/vectors.py`, 18 checks: RFC 10073's test vector for id-MLDSA87-Ed448-SHAKE256
  (Appendix E), read from a copy that you supply and checked against its pinned SHA-256 (see
  [SOURCES.md](SOURCES.md)): the public key of its sk is its pk; its s and sWithContext verify
  with their contexts and not with each other's, nor over another message; and the driver's
  signatures with each context, with rnd zero and random, verify with their own context only and
  have the vector's Ed448 half, byte for byte. Their ML-DSA halves cannot be compared with the
  vector's, since Appendix E does not give the rnd that made it. The reader asserts that the
  file has the 21 cases, the message and the context that the appendix describes.
- `tests/openssl.py`, 250 checks over 10 rounds (and 1,250 over 50): the composite assembled
  from OpenSSL 3.5.5's ML-DSA-87 (key from the seed, signing M' with the Label as its context,
  rnd by `hextest-entropy` or `deterministic:1`) and Ed448, with M' by Python's hashlib. In each
  round, on a random private key, message and context: the driver's public key and signature
  equal OpenSSL's, byte for byte; OpenSSL verifies each half of the driver's signature; and the
  driver rejects 17 altered signatures: each half corrupted, each half from another message's
  signature, another message, another context, the signature one byte short or long, the key one
  byte short, the halves' bytes in the other order, and composites that OpenSSL's components make
  with a wrong Label, a wrong prefix, the length octet left out, PH of 32 octets, ML-DSA without
  the Label, and Ed448 with the Label as its context. A context of 256 octets gives
  `context-too-long` from signing and `invalid` from verification, also for a composite over the
  M' whose length octet would wrap to 0.
- `tests/protocol.py`: 67 malformed requests each stop the driver with exit status 2 after it
  has answered the request before; a line that is not UTF-8 stops it with status 1; 11
  well-formed edge cases pass (keys and signatures of other lengths answered `invalid`, `-` for
  no bytes, upper-case hex, empty lines, a missing final newline).

**Planted bugs.** By hand, each reverted (the patches are not in this repository):

| Bug | Proof (`bazel build //composite_mldsa //cli:compositecli`) | Tests, on a build without proofs |
|---|---|---|
| 1. The Label's last octet changed ("…SHAKE257") | **Fails**: the `prove!`s that M' is the specification's, in `sign` and `verify` | vectors 12 of 18; OpenSSL 210 of 250 |
| 2. The context's length octet left out of M' | **Fails**: `message_representative`'s contract | vectors 12 of 18; OpenSSL 210 of 250 |
| 3. The signature's halves swapped (edSig ‖ mldsaSig) | **Fails**: `assemble_signature`'s contract, and its `twin` clause | vectors 10 of 18; OpenSSL 210 of 250 |
| 4. PH of 32 octets in signing | **Fails**: `sign`'s `prove!` that M' is the specification's | vectors 10 of 18; OpenSSL 210 of 250 |
| 5. Ed448 given the Label as its context | **Fails**: `assemble_signature`'s contract, and its `twin` clause | vectors 10 of 18; OpenSSL 220 of 250 |
| 6. `verify` passes `true` for ML-DSA's verdict | **Passes**: no contract can name that verdict while ML-DSA has no functional contract | vectors all pass; OpenSSL 220 of 250 |
| 7. `verify` without its check that the context is at most 255 octets | **Fails**: `message_representative`'s `requires`, and `verify`'s contract | vectors all pass; OpenSSL 240 of 250 (the composites over the wrapped M', a test added for this bug) |
| 8. The driver without its check that a field has the right length | **Fails**: under `#![never_panics]`, `text-unhex_array`'s goal that `copy_from_slice` cannot panic | (not run) |

## Layout

| Path | Contents |
|---|---|
| `composite_mldsa/src/combiner.rt` | What the algorithms share: Prefix and M' |
| `composite_mldsa/src/mldsa87_ed448.rt` | id-MLDSA87-Ed448-SHAKE256: the Label, the sizes, the three public functions and the `assemble_*` functions |
| `composite_mldsa/src/lib.rt` | The crate's root and `SignOutcome` |
| `composite_mldsa/specs/Lib.antt` | What the contracts cite: Prefix, M', the Label, the outcome of signing and verification as functions of the components' results |
| `composite_mldsa/proofs/` | The answers that the default tactic leaves: the append loop's invariant and end, and the long context's witnesses |
| `cli/` | The test driver: a proved program, whose verdict covers the executable that the tests run |
| `tests/` | The RFC vector, OpenSSL and protocol tests |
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
graph, so rattle-mldsa and rattle-ed448 build here with it, not with the older one that they pin.

Then, with [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`:

```sh
bazel build //composite_mldsa //cli:compositecli   # exit 0: the proofs check, and the driver has its verdict
curl -sSLo /tmp/testvectors.json https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/f0627ab34acfe1aee0abce4bee91ed2b577eab76/src/testvectors.json
python3 -I tests/vectors.py bazel-bin/cli/compositecli /tmp/testvectors.json
python3 -I tests/openssl.py bazel-bin/cli/compositecli 10 1   # rounds, seed; needs OpenSSL 3.5 or later
python3 -I tests/protocol.py bazel-bin/cli/compositecli
```

From a clean output tree, that build took 3 min 28 s on 8 cores of this machine, most of it
checking the proofs of Rattle's standard library and of the components. Checking this crate's
own theorem takes about 37 s, and the driver's theorem and verdict about 8 s more. The driver it
builds has SHA-256 `6e7f8707dc4475b4694e2affb9e6bbca0a14179df58f1b72956720b04d912e0b` for us,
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
- the bodies of the three public functions, a few lines that give ML-DSA its inputs and pass its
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
