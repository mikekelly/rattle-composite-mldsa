"""RFC 10073's test vector for id-MLDSA87-Ed448-SHAKE256 (Appendix E).

    python3 -I tests/vectors.py bazel-bin/cli/compositecli TESTVECTORS.json

TESTVECTORS.json is the JSON of RFC 10073 Appendix E, which lamps-wg/draft-composite-sigs
publishes unwrapped as src/testvectors.json; this repository does not include it (SOURCES.md
says where to get it). The test checks its SHA-256 against the pinned copy before reading it,
that it holds the 21 test cases and the message and context that Appendix E describes, and that
exactly one case is id-MLDSA87-Ed448-SHAKE256.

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
"""

import base64
import hashlib
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
from driver import MLDSA_SIG, SIG  # noqa: E402

VECTORS_SHA256 = "a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0"
MESSAGE = b"The quick brown fox jumps over the lazy dog."
CONTEXT = b"The lethargic, colorless dog sat beneath the energetic, stationary fox."


def load(path):
    data = open(path, "rb").read()
    have = hashlib.sha256(data).hexdigest()
    if have != VECTORS_SHA256:
        raise SystemExit(f"FAIL: {path} has SHA-256 {have}, not the pinned {VECTORS_SHA256}")
    vectors = json.loads(data)
    driver.require(base64.b64decode(vectors["m"]) == MESSAGE, "the file's message is not Appendix E's")
    driver.require(base64.b64decode(vectors["ctx"]) == CONTEXT, "the file's context is not Appendix E's")
    driver.require(len(vectors["tests"]) == 21, f"{len(vectors['tests'])} test cases, not 21")
    cases = [t for t in vectors["tests"] if t["tcId"] == "id-MLDSA87-Ed448-SHAKE256"]
    driver.require(len(cases) == 1, f"{len(cases)} cases for id-MLDSA87-Ed448-SHAKE256, not 1")
    case = {k: base64.b64decode(cases[0][k]) for k in ("pk", "sk", "s", "sWithContext")}
    driver.require([len(case[k]) for k in ("pk", "sk", "s", "sWithContext")] == [driver.PK, driver.SK, SIG, SIG],
                   "the case's pk, sk, s or sWithContext has the wrong length")
    return case


def main():
    binary, path = sys.argv[1], sys.argv[2]
    v = load(path)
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
    checks.finish("RFC 10073 Appendix E, id-MLDSA87-Ed448-SHAKE256", 7 + 3 * len(signed))


if __name__ == "__main__":
    main()
