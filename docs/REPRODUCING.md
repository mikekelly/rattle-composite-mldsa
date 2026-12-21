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
rattle-mldsa (at `f36032f`), rattle-sha2 (at `917a2f2`) and rattle-sha3 (at `74185fa`) at the
commits pinned in `MODULE.bazel`; the root module's pins apply to the whole graph.

**A development state.** rattle-ed448 and rattle-p384 are not fetched: `MODULE.bazel` takes
them by `local_path_override` from sibling checkouts, `../rattle-ed448-roadmap` and
`../rattle-p384-roadmap`, on their branch `roadmap`, at `b549616` and `32cf158`, where
`EdwardsLaws`, `RcbLaws` and `GroupLaws` are proved and their functions have unconditional
`affine` clauses. Those commits are not published yet. At publication both overrides are to be
replaced by `git_override`s at the published commits, as the comments in `MODULE.bazel` say;
until then, check both checkouts before building:

```sh
git -C ../rattle-ed448-roadmap rev-parse HEAD   # b54961643988ccb9aed80e916afd2c6ebfd58cb1
git -C ../rattle-p384-roadmap rev-parse HEAD    # 32cf15836bdecb335224cd28ae69063468d3188a
git -C ../rattle-ed448-roadmap status --porcelain; git -C ../rattle-p384-roadmap status --porcelain   # nothing
```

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

In the development state above (rattle-ed448 at `b549616`, rattle-p384 at `32cf158`,
rattle-sha2 at `917a2f2`), on 21 December 2026, `bazel build --jobs=4 //...` took 54 s on 6
cores with a disk cache that held Rattle's libraries and the components' proofs, and the driver
it builds has SHA-256 `ee150d370e706d53f215076bf6d019ff5cd2ee4ea54e93f6fa0d8b9c54dcd87d`. The
three test scripts take about 4 s together, with 10 rounds, and pass: 55 checks, 1,082 checks,
and 249 malformed requests and 39 edge cases with 0 failures, against OpenSSL 3.5.5.
Settings for one machine, such as `--jobs`, go in an untracked `user.bazelrc`.

A successful run ends each test script with a summary line and exit status 0:
`tests/vectors.py` and `tests/openssl.py` print the number of checks and `all passed`, and
`tests/protocol.py` prints `0 failures`. What the suites check is in [TESTING.md](TESTING.md).
