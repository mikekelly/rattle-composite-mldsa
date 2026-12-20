"""RFC 10073's test vectors for id-MLDSA87-Ed448-SHAKE256, id-MLDSA65-ECDSA-P384-SHA512 and
id-MLDSA87-ECDSA-P384-SHA512 (Appendix E).

    python3 -I tests/vectors.py bazel-bin/cli/compositecli TESTVECTORS.json

TESTVECTORS.json is the JSON of RFC 10073 Appendix E, which lamps-wg/draft-composite-sigs
publishes unwrapped as src/testvectors.json; this repository does not include it (SOURCES.md
says where to get it). The test checks its SHA-256 against the pinned copy before reading it,
that it holds the 21 test cases and the message and context that Appendix E describes, and that
exactly one case is each algorithm.

The vector's message m is "The quick brown fox jumps over the lazy dog." and its signatures s
and sWithContext are over m with an empty context and with the context "The lethargic,
colorless dog sat beneath the energetic, stationary fox.". With the vector's sk and pk:
- the driver's public key of sk is pk;
- s verifies with the empty context, and sWithContext with the context; neither verifies with
  the other's context, nor over another message;
- the driver signs m with each context, with ML-DSA's randomness all zero (the deterministic
  variant) and with random bytes: each signature verifies with its own context and not with the
  other, and its Ed448 half, which is deterministic, is the vector's, byte for byte. Its ML-DSA
  half is not compared with the vector's: Appendix E does not say what randomness made it.

For each ECDSA-P384 algorithm, with the vector's sk and pk (18 checks each):
- the driver's public key of sk is pk, and its `privatekey` of sk's seed and d is sk: so the
  vector's tradSK is the ECPrivateKey that the driver makes and accepts;
- s and sWithContext verify as above, and do not with the other's context nor over another
  message;
- the driver signs m with each context, with rnd zero and random: each signature verifies with
  its own context and not with the other. Appendix E does not say how the vectors' ECDSA k was
  made, so their ECDSA halves cannot be reproduced byte for byte and are not compared; the
  driver's, from RFC 6979, are the same for both values of rnd.
"""

import base64
import hashlib
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
from driver import EC_ALGS, MLDSA_SIG, SIG  # noqa: E402

VECTORS_SHA256 = "a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0"
MESSAGE = b"The quick brown fox jumps over the lazy dog."
CONTEXT = b"The lethargic, colorless dog sat beneath the energetic, stationary fox."


TC_IDS = {"mldsa87-ed448": "id-MLDSA87-Ed448-SHAKE256", "mldsa65-ecdsa-p384": "id-MLDSA65-ECDSA-P384-SHA512",
          "mldsa87-ecdsa-p384": "id-MLDSA87-ECDSA-P384-SHA512"}


def case_of(vectors, tc_id):
    cases = [t for t in vectors["tests"] if t["tcId"] == tc_id]
    driver.require(len(cases) == 1, f"{len(cases)} cases for {tc_id}, not 1")
    return {k: base64.b64decode(cases[0][k]) for k in ("pk", "sk", "s", "sWithContext")}


def load(path):
    data = open(path, "rb").read()
    have = hashlib.sha256(data).hexdigest()
    if have != VECTORS_SHA256:
        raise SystemExit(f"FAIL: {path} has SHA-256 {have}, not the pinned {VECTORS_SHA256}")
    vectors = json.loads(data)
    driver.require(base64.b64decode(vectors["m"]) == MESSAGE, "the file's message is not Appendix E's")
    driver.require(base64.b64decode(vectors["ctx"]) == CONTEXT, "the file's context is not Appendix E's")
    driver.require(len(vectors["tests"]) == 21, f"{len(vectors['tests'])} test cases, not 21")
    case = case_of(vectors, TC_IDS["mldsa87-ed448"])
    driver.require([len(case[k]) for k in ("pk", "sk", "s", "sWithContext")] == [driver.PK, driver.SK, SIG, SIG],
                   "the case's pk, sk, s or sWithContext has the wrong length")
    ec_cases = {}
    for alg in EC_ALGS:
        c = case_of(vectors, TC_IDS[alg.name])
        driver.require(len(c["pk"]) == alg.pk and len(c["sk"]) == alg.sk, f"{alg.name}: pk or sk has the wrong length")
        driver.require(alg.mldsa_sig + 8 <= len(c["s"]) <= alg.max_sig and alg.mldsa_sig + 8 <= len(c["sWithContext"]) <= alg.max_sig,
                       f"{alg.name}: s or sWithContext has a length outside the algorithm's")
        ec_cases[alg.name] = c
    return case, ec_cases


def check_ecdsa(binary, alg, v, checks, rng):
    """The 18 checks for one ECDSA-P384 algorithm."""
    pk, sk = v["pk"], v["sk"]
    seed, d = sk[:32], sk[32 + len(driver.EC_HEAD):32 + len(driver.EC_HEAD) + 48]
    n = alg.name
    signed = [(ctx, rnd) for ctx in (b"", CONTEXT) for rnd in (bytes(32), rng.randbytes(32))]
    requests = [alg.public(sk), alg.privatekey(seed, d),
                alg.verify(pk, MESSAGE, b"", v["s"]), alg.verify(pk, MESSAGE, CONTEXT, v["sWithContext"]),
                alg.verify(pk, MESSAGE, CONTEXT, v["s"]), alg.verify(pk, MESSAGE, b"", v["sWithContext"]),
                alg.verify(pk, MESSAGE + b" ", b"", v["s"]), alg.verify(pk, MESSAGE + b" ", CONTEXT, v["sWithContext"])]
    requests += [alg.sign(sk, rnd, MESSAGE, ctx) for ctx, rnd in signed]
    out = driver.answers(binary, requests)
    checks.expect(f"{n}: the public key of sk is pk", out[0], pk.hex())
    checks.expect(f"{n}: the private key of sk's seed and d is sk", out[1], sk.hex())
    checks.expect(f"{n}: s verifies with the empty context", out[2], "valid")
    checks.expect(f"{n}: sWithContext verifies with the context", out[3], "valid")
    checks.expect(f"{n}: s does not verify with the context", out[4], "invalid")
    checks.expect(f"{n}: sWithContext does not verify with the empty context", out[5], "invalid")
    checks.expect(f"{n}: s does not verify over another message", out[6], "invalid")
    checks.expect(f"{n}: sWithContext does not verify over another message", out[7], "invalid")
    sigs = out[8:]
    requests = []
    for (ctx, rnd), sig in zip(signed, sigs):
        other = CONTEXT if not ctx else b""
        body = bytes.fromhex(sig) if all(c in "0123456789abcdef" for c in sig) and len(sig) % 2 == 0 else b""
        requests += [alg.verify(pk, MESSAGE, ctx, body), alg.verify(pk, MESSAGE, other, body)]
    verdicts = driver.answers(binary, requests)
    for i, (mine, other) in enumerate(zip(verdicts[0::2], verdicts[1::2])):
        checks.expect(f"{n}: the driver's signature {i} verifies", mine, "valid")
        checks.expect(f"{n}: the driver's signature {i} does not verify with the other context", other, "invalid")
    for i in (0, 2):
        checks.expect(f"{n}: the driver's ECDSA half, from RFC 6979, does not depend on rnd ({'empty' if i == 0 else 'the'} context)",
                      sigs[i][2 * alg.mldsa_sig:], sigs[i + 1][2 * alg.mldsa_sig:])


def main():
    binary, path = sys.argv[1], sys.argv[2]
    v, ec_cases = load(path)
    pk, sk = v["pk"], v["sk"]
    checks = driver.Checks()
    rng = random.Random(1)
    signed = [(ctx, want, rnd) for ctx, want in ((b"", v["s"]), (CONTEXT, v["sWithContext"]))
              for rnd in (bytes(32), rng.randbytes(32))]
    requests = [driver.public(sk),
                driver.verify(pk, MESSAGE, b"", v["s"]), driver.verify(pk, MESSAGE, CONTEXT, v["sWithContext"]),
                driver.verify(pk, MESSAGE, CONTEXT, v["s"]), driver.verify(pk, MESSAGE, b"", v["sWithContext"]),
                driver.verify(pk, MESSAGE + b" ", b"", v["s"]), driver.verify(pk, MESSAGE + b" ", CONTEXT, v["sWithContext"])]
    requests += [driver.sign(sk, rnd, MESSAGE, ctx) for ctx, _, rnd in signed]
    out = driver.answers(binary, requests)
    checks.expect("the public key of sk is pk", out[0], pk.hex())
    checks.expect("s verifies with the empty context", out[1], "valid")
    checks.expect("sWithContext verifies with the context", out[2], "valid")
    checks.expect("s does not verify with the context", out[3], "invalid")
    checks.expect("sWithContext does not verify with the empty context", out[4], "invalid")
    checks.expect("s does not verify over another message", out[5], "invalid")
    checks.expect("sWithContext does not verify over another message", out[6], "invalid")
    ours = out[7:]
    requests = []
    for (ctx, want, rnd), sig in zip(signed, ours):
        name = f"the driver's signature with {'the' if ctx else 'the empty'} context, rnd {'0' if not any(rnd) else 'random'}"
        if len(sig) != 2 * SIG:
            for what in (": its Ed448 half is the vector's", " verifies", " does not verify with the other context"):
                checks.expect(name + what, sig, "a signature")
            continue
        checks.expect(name + ": its Ed448 half is the vector's", sig[2 * MLDSA_SIG:], want[MLDSA_SIG:].hex())
        other = CONTEXT if not ctx else b""
        requests += [driver.verify(pk, MESSAGE, ctx, bytes.fromhex(sig)), driver.verify(pk, MESSAGE, other, bytes.fromhex(sig))]
    verdicts = driver.answers(binary, requests)
    for i, (mine, other) in enumerate(zip(verdicts[0::2], verdicts[1::2])):
        checks.expect(f"the driver's signature {i} verifies", mine, "valid")
        checks.expect(f"the driver's signature {i} does not verify with the other context", other, "invalid")
    for alg in EC_ALGS:
        check_ecdsa(binary, alg, ec_cases[alg.name], checks, rng)
    checks.finish("RFC 10073 Appendix E, its three algorithms here", 7 + 3 * len(signed) + 18 * len(EC_ALGS))


if __name__ == "__main__":
    main()
