# Reproducing the build and the tests

The prerequisites, the pinned versions, the commands and the measured results. The
[README](../README.md#quick-start) has the short version.

## Prerequisites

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
rattle-mldsa (at `f36032f`), rattle-sha2 (at `917a2f2`), rattle-sha3 (at `74185fa`),
rattle-ed448 (at `b549616`) and rattle-p384 (at `32cf158`) at the commits pinned in
`MODULE.bazel`; the root module's pins apply to the whole graph. rattle-ed448 and rattle-p384
are pinned at commits of their branch `roadmap`, where `EdwardsLaws`, `RcbLaws` and `GroupLaws`
are proved and their functions have unconditional `affine` clauses.

rattle-p384 at `32cf158` pins the same rattle-sha2, `917a2f2`, which adds SHA-256 to the
`c8a2f37` pinned here before and leaves SHA-384, SHA-512 and HMAC as they were. rattle-ed448
pins the same rattle-sha3; rattle-mldsa pins an older one, `4a6ba8d`, so here it builds, and
its proofs are checked, with `74185fa` in place of the one that its own README's results were
measured with.

## Check the pins

`MODULE.bazel` takes Rattle from that path, whatever is checked out there, so check it first:

```sh
git -C ../rattle rev-parse HEAD             # 3237c1496bb7566637d2bacf51c67d8c984d4e56
sha256sum ../rattle/rattle/build/rattle     # f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0
```

## Build and test

With [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`:

```sh
bazel build //...   # exit 0: the proofs check, and the driver has its verdict
vectors="$(mktemp -d)/testvectors.json"   # RFC 10073's test vectors are not in this repository
curl -sSLo "$vectors" https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/f0627ab34acfe1aee0abce4bee91ed2b577eab76/src/testvectors.json
python3 -I tests/vectors.py bazel-bin/cli/compositecli "$vectors"
python3 -I tests/openssl.py bazel-bin/cli/compositecli 10 1   # rounds, seed; needs OpenSSL 3.5 or later
python3 -I tests/protocol.py bazel-bin/cli/compositecli
```

## Measured results

From a clean output tree, with the components pinned by Git (rattle-ed448 at `d924d6b`,
rattle-p384 at `17df049`, rattle-sha2 at `c8a2f37`), that build took 3 min 42 s on 8 cores,
most of it checking the proofs of Rattle's standard library and of the components. Checking
this crate's own theorem takes about 84 s, and the driver's theorem and verdict about 18 s
more. That configuration's driver had SHA-256
`3d7ca04ad64ba931cfe36dd7fdb09bdda82345517f6d71565b2e714cffeaa8cb`.

At the pins above (rattle-ed448 at `b549616`, rattle-p384 at `32cf158`, rattle-sha2 at
`917a2f2`), then taken from local checkouts of those commits, on 21 December 2026, `bazel build --jobs=4 //...` took 54 s on 6
cores with a disk cache that held Rattle's libraries and the components' proofs, and the driver
it builds has SHA-256 `ee150d370e706d53f215076bf6d019ff5cd2ee4ea54e93f6fa0d8b9c54dcd87d`. The
three test scripts take about 4 s together, with 10 rounds, and pass: 55 checks, 1,082 checks,
and 249 malformed requests and 39 edge cases with 0 failures, against OpenSSL 3.5.5.

On 23 December 2026, after adding the `canonical` clause and the boundary checks for d, the
build with the Git pins in `MODULE.bazel` passed again (`bazel --batch build --jobs=1 //...`,
8.3 s with cached proofs). The driver SHA-256 was unchanged,
`ee150d370e706d53f215076bf6d019ff5cd2ee4ea54e93f6fa0d8b9c54dcd87d`. All 55 vector
checks and 1,094 OpenSSL 3.5.5 checks passed with 10 rounds and seed 1. The protocol suite
reported zero failures for 249 malformed requests, 39 well-formed edge cases and one
input error. The proof failure for [bug 14](TESTING.md#planted-bugs) was measured separately.

Settings for one machine, such as `--jobs`, go in an untracked `user.bazelrc`.

A successful run ends each test script with a summary line and exit status 0:
`tests/vectors.py` and `tests/openssl.py` print the number of checks and `all passed`, and
`tests/protocol.py` prints `0 failures`. What the suites check is in [TESTING.md](TESTING.md).
