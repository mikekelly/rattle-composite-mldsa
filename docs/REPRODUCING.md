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
rattle-mldsa (at `f36032f`), rattle-ed448 (at `d924d6b`), rattle-p384 (at `17df049`),
rattle-sha2 (at `c8a2f37`) and rattle-sha3 (at `74185fa`) at the commits pinned in
`MODULE.bazel`; the root module's pins apply to the whole graph. rattle-p384 pins the same
rattle-sha2. rattle-ed448 pins the same rattle-sha3; rattle-mldsa pins an older one, `4a6ba8d`, so here
it builds, and its proofs are checked, with `74185fa` in place of the one that its own README's
results were measured with.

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

From a clean output tree, that build took 3 min 42 s on 8 cores, most of it
checking the proofs of Rattle's standard library and of the components. Checking this crate's
own theorem takes about 84 s, and the driver's theorem and verdict about 18 s more. The driver
it builds has SHA-256 `3d7ca04ad64ba931cfe36dd7fdb09bdda82345517f6d71565b2e714cffeaa8cb` for
us, from a clean build of this Git-pinned configuration. The three test scripts take about 3 s
together, with 10 rounds. Settings for one machine, such as `--jobs`, go in an untracked `user.bazelrc`.

A successful run ends each test script with a summary line and exit status 0:
`tests/vectors.py` and `tests/openssl.py` print the number of checks and `all passed`, and
`tests/protocol.py` prints `0 failures`. What the suites check is in [TESTING.md](TESTING.md).
