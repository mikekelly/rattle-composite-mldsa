"""RFC 10073's composites assembled from OpenSSL's components, against the driver:
id-MLDSA87-Ed448-SHAKE256, then id-MLDSA65-ECDSA-P384-SHA512 and id-MLDSA87-ECDSA-P384-SHA512.

    python3 -I tests/openssl.py bazel-bin/cli/compositecli [ROUNDS] [SEED]

OpenSSL 3.5 has no composite ML-DSA, but has both components, so this builds the composite from
them as RFC 10073 describes it, with M' computed by Python's hashlib, and compares it with the
driver's byte for byte: OpenSSL's ML-DSA-87 (its key from the 32-byte seed by `-pkeyopt
hexseed`, signing M' with the Label as its context by `hexcontext-string`, with ML-DSA's rnd
given by `hextest-entropy`, or by `deterministic:1` for rnd = 0) and OpenSSL's Ed448 (its key
from the 57-byte private key, signing M' with no context).

Each of ROUNDS rounds (10 by default) draws a private key, a message of 0 to 300 bytes, a context
of 0 to 255 bytes (empty one round in four) and rnd (zero one round in three), from a generator
seeded with SEED, and checks:
- the driver's public key is OpenSSL's ML-DSA-87 public key followed by its Ed448 public key;
- the driver's signature is OpenSSL's ML-DSA-87 signature followed by its Ed448 signature,
  byte for byte; OpenSSL verifies each half of it, and the driver verifies it;
- the driver rejects its signature with one bit flipped in the ML-DSA half, and in the Ed448
  half; with each half from a signature of another message (halves swapped between two
  composites); with another message; with another context (a byte added, or removed at
  255 bytes; or the context replaced); truncated by one byte and extended by one (`invalid`, without a call); with the
  public key truncated by one byte; and with the two halves' bytes in the other order;
- composites that OpenSSL's components make in a way that RFC 10073 does not, each of which the
  driver must reject: with a label that differs in its last byte; with another prefix; with the
  context's length byte left out; with PH giving 32 bytes in place of 64; with ML-DSA given no
  context in place of the Label; and with Ed448 given the Label as its context;
- with a context of 256 bytes, the driver's signing gives `context-too-long`, and its
  verification gives `invalid`, both of the round's signature and of OpenSSL's composite over
  the M' whose length byte would wrap to 0 (which only the length check rejects).
That is 25 checks a round. Then, on one more private key, for contexts of 0, 1, 254 and 255
bytes (the length byte's least and greatest values, and their neighbours), each over the empty
message and over one of 1 to 300 bytes, and each with rnd = 0 (`deterministic:1`) and with
random rnd: the driver's signature is OpenSSL's components', byte for byte, and verifies. That
is 32 checks more.

Each ECDSA-P384 algorithm is built from OpenSSL's ML-DSA-65 or ML-DSA-87 (as above) and its
ECDSA on P-384 with SHA-384 (`-digest sha384`), with the private key from RFC 5915's
ECPrivateKey; its deterministic signatures (`nonce-type:1`, RFC 6979) are the ones compared,
and M' has PH = SHA-512. Each of ROUNDS rounds draws an ML-DSA seed, a d in [1, n − 1], a
message, a context and rnd as above, and checks (33 checks):
- the driver's `privatekey` of the seed and d is seed ‖ ECPrivateKey(d), its public key is
  OpenSSL's ML-DSA public key followed by its uncompressed P-384 point, and its signature is
  OpenSSL's ML-DSA signature followed by its deterministic DER ECDSA signature, byte for byte;
  OpenSSL verifies each half; and the driver verifies a composite whose ECDSA half OpenSSL made
  with a random k;
- the driver rejects its signature with a bit flipped in either half, with either half from
  another message's composite, with another message or context, truncated or extended by one
  octet, cut to ML-DSA's signature alone or one octet shorter, with the key truncated, and with
  the halves in the other order; with the DER signature changed: in BER's long form for the
  SEQUENCE's length (valid BER, not DER), with a redundant leading zero in r's INTEGER (invalid
  in BER and DER alike), and with tag 31 (SET) for the SEQUENCE or 03 (BIT STRING) for r's
  INTEGER (the wrong types); and composites
  with a wrong Label or prefix, the length octet left out, PH = SHA-384, ML-DSA without the
  Label, or ECDSA with SHA-512;
- it accepts the composite with (r, n − s) for ECDSA's (r, s): ECDSA's own malleability, which
  RFC 10073 §9.2.2 says passes through to the composite;
- a context of 256 octets as for Ed448.
Then, once per algorithm, 32 checks at the boundary contexts as above, and 44 on private keys:
each of the 16 octets that surround d in the ECPrivateKey changed (the driver's public key
`invalid-private-key`, its signing `traditional-failed`), d = 0 and d = n refused the same way,
d = 1 and d = n − 1 giving OpenSSL's public key and signature, and all four boundary values
encoded as exactly 48 octets between the fixed head and tail.

The run fails unless it made 25 × ROUNDS + 32 checks for Ed448 and 33 × ROUNDS + 76 for each
ECDSA-P384 algorithm.
"""

import hashlib
import os
import random
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
from driver import EC_ALGS, ED_PK, LABEL, MLDSA_PK, MLDSA_SIG, P384_N, PREFIX, SIG, ec_private_key  # noqa: E402

# PKCS #8 for an Ed448 private key (RFC 8410): the DER before the 57 octets of the key.
ED448_PKCS8_HEAD = bytes.fromhex("3047020100300506032b6571043b0439")


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


class Keys:
    """OpenSSL's two component keys for a composite private key seed ‖ edSK, in `directory`."""

    def __init__(self, directory, name, sk):
        self.directory = directory
        self.mldsa = os.path.join(directory, f"{name}-mldsa.pem")
        self.ed448 = os.path.join(directory, f"{name}-ed448.der")
        openssl("genpkey", "-algorithm", "ML-DSA-87", "-pkeyopt", f"hexseed:{sk[:32].hex()}", "-out", self.mldsa)
        with open(self.ed448, "wb") as f:
            f.write(ED448_PKCS8_HEAD + sk[32:])
        self.public = (openssl("pkey", "-in", self.mldsa, "-pubout", "-outform", "DER")[-MLDSA_PK:]
                       + openssl("pkey", "-in", self.ed448, "-inform", "DER", "-pubout", "-outform", "DER")[-ED_PK:])

    def path(self, name, data):
        p = os.path.join(self.directory, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def mldsa_sign(self, mprime, rnd, context=LABEL, deterministic=False):
        args = ["pkeyutl", "-sign", "-rawin", "-inkey", self.mldsa, "-in", self.path("m.bin", mprime)]
        if context:
            args += ["-pkeyopt", f"hexcontext-string:{context.hex()}"]
        args += ["-pkeyopt", "deterministic:1"] if deterministic else ["-pkeyopt", f"hextest-entropy:{rnd.hex()}"]
        return openssl(*args)

    def ed448_sign(self, mprime, context=b""):
        args = ["pkeyutl", "-sign", "-rawin", "-inkey", self.ed448, "-keyform", "DER", "-in", self.path("m.bin", mprime)]
        if context:
            args += ["-pkeyopt", "instance:Ed448", "-pkeyopt", f"hexcontext-string:{context.hex()}"]
        return openssl(*args)

    def mldsa_verifies(self, mprime, sig):
        proc = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-inkey", self.mldsa, "-in", self.path("m.bin", mprime),
                               "-sigfile", self.path("s.bin", sig), "-pkeyopt", f"hexcontext-string:{LABEL.hex()}"],
                              capture_output=True)
        return proc.returncode == 0

    def ed448_verifies(self, mprime, sig):
        proc = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-inkey", self.ed448, "-keyform", "DER",
                               "-in", self.path("m.bin", mprime), "-sigfile", self.path("s.bin", sig)], capture_output=True)
        return proc.returncode == 0


def flip(data, start, end, rng):
    out = bytearray(data)
    out[rng.randrange(start, end)] ^= 1 << rng.randrange(8)
    return bytes(out)


BOUNDARY_CONTEXTS = (0, 1, 254, 255)
CHECKS_PER_ROUND, BOUNDARY_CHECKS = 25, 32
EC_CHECKS_PER_ROUND, EC_KEY_CHECKS = 33, 44


class EcKeys:
    """OpenSSL's two component keys for an ECDSA-P384 composite private key
    seed ‖ ECPrivateKey(d), in `directory`."""

    def __init__(self, directory, name, alg, seed, d):
        self.directory, self.alg = directory, alg
        self.mldsa = os.path.join(directory, f"{name}-mldsa.pem")
        self.ec = os.path.join(directory, f"{name}-ec.pem")
        openssl("genpkey", "-algorithm", alg.mldsa, "-pkeyopt", f"hexseed:{seed.hex()}", "-out", self.mldsa)
        der = os.path.join(directory, f"{name}-ec.der")
        with open(der, "wb") as f:
            f.write(ec_private_key(d))
        openssl("ec", "-inform", "DER", "-in", der, "-out", self.ec)
        self.public = (openssl("pkey", "-in", self.mldsa, "-pubout", "-outform", "DER")[-alg.mldsa_pk:]
                       + openssl("pkey", "-in", self.ec, "-pubout", "-outform", "DER")[-97:])

    def path(self, name, data):
        p = os.path.join(self.directory, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def mldsa_sign(self, mprime, rnd, context=None, deterministic=False):
        context = self.alg.label if context is None else context
        args = ["pkeyutl", "-sign", "-rawin", "-inkey", self.mldsa, "-in", self.path("m.bin", mprime)]
        if context:
            args += ["-pkeyopt", f"hexcontext-string:{context.hex()}"]
        args += ["-pkeyopt", "deterministic:1"] if deterministic else ["-pkeyopt", f"hextest-entropy:{rnd.hex()}"]
        return openssl(*args)

    def ecdsa_sign(self, mprime, deterministic=True, digest="sha384"):
        args = ["pkeyutl", "-sign", "-rawin", "-digest", digest, "-inkey", self.ec, "-in", self.path("m.bin", mprime)]
        if deterministic:
            args += ["-pkeyopt", "nonce-type:1"]
        return openssl(*args)

    def mldsa_verifies(self, mprime, sig):
        proc = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-inkey", self.mldsa, "-in", self.path("m.bin", mprime),
                               "-sigfile", self.path("s.bin", sig), "-pkeyopt", f"hexcontext-string:{self.alg.label.hex()}"],
                              capture_output=True)
        return proc.returncode == 0

    def ecdsa_verifies(self, mprime, der):
        proc = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-digest", "sha384", "-inkey", self.ec,
                               "-in", self.path("m.bin", mprime), "-sigfile", self.path("s.bin", der)], capture_output=True)
        return proc.returncode == 0


def der_int(x):
    body = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return b"\x02" + bytes([len(body)]) + body


def der_signature(r, s):
    body = der_int(r) + der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def der_parts(der):
    """r and s of a DER signature (one that OpenSSL or the driver made)."""
    lr = der[3]
    ls = der[5 + lr]
    return int.from_bytes(der[4:4 + lr], "big"), int.from_bytes(der[6 + lr:6 + lr + ls], "big")


def random_d(rng):
    return (1 + rng.randrange(P384_N - 1)).to_bytes(48, "big")


def ecdsa_round(binary, alg, r, rng, directory, checks):
    seed, d = rng.randbytes(32), random_d(rng)
    message = rng.randbytes(rng.randrange(301))
    ctx = b"" if r % 4 == 0 else rng.randbytes(rng.randrange(256))
    rnd = bytes(32) if r % 3 == 0 else rng.randbytes(32)
    keys = EcKeys(directory, f"{alg.name}-{r}", alg, seed, d)
    sk = seed + ec_private_key(d)
    mprime = alg.representative(message, ctx)
    expected = keys.mldsa_sign(mprime, rnd, deterministic=(r % 6 == 0)) + keys.ecdsa_sign(mprime)
    other_message = message + b"\x00"
    other_mprime = alg.representative(other_message, ctx)
    other = keys.mldsa_sign(other_mprime, rnd) + keys.ecdsa_sign(other_mprime)
    randomized = keys.mldsa_sign(mprime, rnd) + keys.ecdsa_sign(mprime, deterministic=False)
    name = f"{alg.name} round {r}"

    sk_hex, pk_hex, sig_hex = driver.answers(binary, [alg.privatekey(seed, d), alg.public(sk), alg.sign(sk, rnd, message, ctx)])
    checks.expect(f"{name}: the private key is seed ‖ ECPrivateKey(d)", sk_hex, sk.hex())
    checks.expect(f"{name}: the public key is OpenSSL's components'", pk_hex, keys.public.hex())
    checks.expect(f"{name}: the signature is OpenSSL's components', byte for byte", sig_hex, expected.hex())
    if sig_hex != expected.hex():
        return
    sig, pk, m = expected, keys.public, alg.mldsa_sig
    mldsa_half, der = sig[:m], sig[m:]
    checks.expect(f"{name}: OpenSSL verifies the ML-DSA half", keys.mldsa_verifies(mprime, mldsa_half), True)
    checks.expect(f"{name}: OpenSSL verifies the ECDSA half", keys.ecdsa_verifies(mprime, der), True)
    r_, s_ = der_parts(der)
    rbody = der_int(r_)[2:]
    ph = hashlib.sha512(message).digest()
    # Each a request with its expected answer.
    cases = [
        ("its own signature", pk, message, ctx, sig, "valid"),
        ("OpenSSL's composite with a random k", pk, message, ctx, randomized, "valid"),
        ("the composite with (r, n - s)", pk, message, ctx, mldsa_half + der_signature(r_, P384_N - s_), "valid"),
        ("a bit flipped in the ML-DSA half", pk, message, ctx, flip(sig, 0, m, rng), "invalid"),
        ("a bit flipped in the ECDSA half's r or s", pk, message, ctx, flip(sig, m + 4, len(sig), rng), "invalid"),
        ("the ML-DSA half of another message's composite", pk, message, ctx, other[:m] + der, "invalid"),
        ("the ECDSA half of another message's composite", pk, message, ctx, mldsa_half + other[m:], "invalid"),
        ("another message", pk, other_message, ctx, sig, "invalid"),
        ("the context with a byte added or removed", pk, message, ctx + b"\x01" if len(ctx) < 255 else ctx[:-1], sig, "invalid"),
        ("the signature truncated by one octet", pk, message, ctx, sig[:-1], "invalid"),
        ("the signature extended by one octet", pk, message, ctx, sig + b"\x00", "invalid"),
        ("the ML-DSA signature alone", pk, message, ctx, mldsa_half, "invalid"),
        ("one octet less than the ML-DSA signature", pk, message, ctx, mldsa_half[:-1], "invalid"),
        ("the public key truncated by one octet", pk[:-1], message, ctx, sig, "invalid"),
        ("the halves in the other order", pk, message, ctx, der + mldsa_half, "invalid"),
        ("the DER in BER's long form for the SEQUENCE's length", pk, message, ctx,
         mldsa_half + b"\x30\x81" + der[1:2] + der[2:], "invalid"),
        ("the DER with a redundant leading zero in r's INTEGER (invalid BER too)", pk, message, ctx,
         mldsa_half + b"\x30" + bytes([der[1] + 1]) + b"\x02" + bytes([len(rbody) + 1]) + b"\x00" + rbody + der_int(s_),
         "invalid"),
        ("the DER with tag 31 (SET) for the SEQUENCE", pk, message, ctx, mldsa_half + b"\x31" + der[1:], "invalid"),
        ("the DER with tag 03 (BIT STRING) for r's INTEGER", pk, message, ctx, mldsa_half + der[:2] + b"\x03" + der[3:], "invalid"),
    ]
    wrong = [
        ("a label that differs in its last byte", alg.representative(message, ctx, label=alg.label[:-1] + b"3"), None, "sha384"),
        ("another prefix", alg.representative(message, ctx, prefix=PREFIX[:-1] + b"4"), None, "sha384"),
        ("the context's length byte left out", PREFIX + alg.label + ctx + ph, None, "sha384"),
        ("PH = SHA-384", alg.representative(message, ctx, ph=hashlib.sha384(message).digest()), None, "sha384"),
        ("ML-DSA given no context", mprime, b"", "sha384"),
        ("ECDSA with SHA-512", mprime, None, "sha512"),
    ]
    for what, m2, mldsa_ctx, digest in wrong:
        composite = keys.mldsa_sign(m2, rnd, context=mldsa_ctx) + keys.ecdsa_sign(m2, digest=digest)
        cases.append((f"OpenSSL's composite with {what}", pk, message, ctx, composite, "invalid"))
    long_ctx = rng.randbytes(256)
    wrapped = PREFIX + alg.label + b"\x00" + long_ctx + ph
    wrapped_sig = keys.mldsa_sign(wrapped, rnd) + keys.ecdsa_sign(wrapped)
    requests = [alg.verify(p, mm, c, sg) for _, p, mm, c, sg, _ in cases]
    requests += [alg.sign(sk, rnd, message, long_ctx), alg.verify(pk, message, long_ctx, sig),
                 alg.verify(pk, message, long_ctx, wrapped_sig)]
    out = driver.answers(binary, requests)
    for (what, *_, want), have in zip(cases, out):
        checks.expect(f"{name}: {what}", have, want)
    checks.expect(f"{name}: signing with a context of 256 bytes", out[-3], "context-too-long")
    checks.expect(f"{name}: verifying the round's signature with a context of 256 bytes", out[-2], "invalid")
    checks.expect(f"{name}: verifying, with a context of 256 bytes, a signature of the M' whose length "
                  "byte wraps to 0", out[-1], "invalid")


def ecdsa_boundary(binary, alg, directory, rng, checks):
    """The boundary contexts for an ECDSA-P384 algorithm: 2 checks for each of 16 signatures."""
    seed, d = rng.randbytes(32), random_d(rng)
    keys = EcKeys(directory, f"{alg.name}-boundary", alg, seed, d)
    sk = seed + ec_private_key(d)
    cases = []
    for message in (b"", rng.randbytes(1 + rng.randrange(300))):
        for n in BOUNDARY_CONTEXTS:
            ctx = rng.randbytes(n)
            for deterministic in (True, False):
                rnd = bytes(32) if deterministic else rng.randbytes(32)
                mprime = alg.representative(message, ctx)
                expected = keys.mldsa_sign(mprime, rnd, deterministic=deterministic) + keys.ecdsa_sign(mprime)
                what = (f"{alg.name}: a context of {n} bytes, {'the empty message' if not message else 'a message'}, "
                        f"{'rnd = 0' if deterministic else 'random rnd'}")
                cases.append((what, message, ctx, rnd, expected))
    sigs = driver.answers(binary, [alg.sign(sk, rnd, message, ctx) for _, message, ctx, rnd, _ in cases])
    verdicts = driver.answers(binary, [alg.verify(keys.public, message, ctx, expected) for _, message, ctx, _, expected in cases])
    for (what, _, _, _, expected), sig, verdict in zip(cases, sigs, verdicts):
        checks.expect(f"{what}: the signature is OpenSSL's components', byte for byte", sig, expected.hex())
        checks.expect(f"{what}: OpenSSL's composite verifies", verdict, "valid")


def ecdsa_private_keys(binary, alg, directory, rng, checks):
    """44 checks of the encoding and the separate range check when a key is used."""
    seed, d, rnd = rng.randbytes(32), random_d(rng), rng.randbytes(32)
    good = seed + ec_private_key(d)
    bad = []
    for i in list(range(7)) + list(range(55, 64)):
        key = bytearray(good)
        key[32 + i] ^= 0x01
        bad.append((f"octet {i} of the ECPrivateKey changed", bytes(key)))
    requests = []
    for _, key in bad:
        requests += [alg.public(key), alg.sign(key, rnd, b"m", b"")]
    out = driver.answers(binary, requests)
    for i, (what, _) in enumerate(bad):
        checks.expect(f"{alg.name}: {what}: the public key", out[2 * i], "invalid-private-key")
        checks.expect(f"{alg.name}: {what}: signing", out[2 * i + 1], "traditional-failed")

    # The encoder preserves all 48 octets, even for an out-of-range d. In particular
    # the 47 leading zeros of d = 1 must survive encoding and reading.
    mprime = alg.representative(b"m", b"")
    for label, value in (("0", 0), ("1", 1), ("n - 1", P384_N - 1), ("n", P384_N)):
        d = value.to_bytes(48, "big")
        what = f"{alg.name}: d = {label}"
        sk = seed + ec_private_key(d)
        encoded, pk, sig = driver.answers(binary, [
            alg.privatekey(seed, d), alg.public(sk), alg.sign(sk, rnd, b"m", b"")
        ])
        checks.expect(f"{what}: the private key encoding", encoded, sk.hex())
        if value in (0, P384_N):
            checks.expect(f"{what}: the public key", pk, "invalid-private-key")
            checks.expect(f"{what}: signing", sig, "traditional-failed")
            continue
        keys = EcKeys(directory, f"{alg.name}-boundary", alg, seed, d)
        expected = keys.mldsa_sign(mprime, rnd) + keys.ecdsa_sign(mprime)
        checks.expect(f"{what}: the public key is OpenSSL's components'", pk, keys.public.hex())
        checks.expect(f"{what}: the signature is OpenSSL's components'", sig, expected.hex())


def boundary(binary, directory, rng, checks):
    """The contexts of BOUNDARY_CONTEXTS bytes, over the empty message and another, with rnd = 0
    and random rnd: 2 checks for each of 16 signatures."""
    sk = rng.randbytes(driver.SK)
    keys = Keys(directory, "boundary", sk)
    cases = []
    for message in (b"", rng.randbytes(1 + rng.randrange(300))):
        for n in BOUNDARY_CONTEXTS:
            ctx = rng.randbytes(n)
            for deterministic in (True, False):
                rnd = bytes(32) if deterministic else rng.randbytes(32)
                mprime = driver.representative(message, ctx)
                expected = keys.mldsa_sign(mprime, rnd, deterministic=deterministic) + keys.ed448_sign(mprime)
                name = (f"a context of {n} bytes, {'the empty message' if not message else 'a message'}, "
                        f"{'rnd = 0' if deterministic else 'random rnd'}")
                cases.append((name, message, ctx, rnd, expected))
    sigs = driver.answers(binary, [driver.sign(sk, rnd, message, ctx) for _, message, ctx, rnd, _ in cases])
    requests = [driver.verify(keys.public, message, ctx, bytes.fromhex(sig) if len(sig) == 2 * SIG else b"")
                for (_, message, ctx, _, _), sig in zip(cases, sigs)]
    verdicts = driver.answers(binary, requests)
    for (name, _, _, _, expected), sig, verdict in zip(cases, sigs, verdicts):
        checks.expect(f"{name}: the signature is OpenSSL's components', byte for byte", sig, expected.hex())
        checks.expect(f"{name}: the signature verifies", verdict, "valid")


def main():
    binary = sys.argv[1]
    rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 10
    driver.require(rounds >= 1, f"ROUNDS must be at least 1, not {rounds}")
    rng = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    version = openssl("version").decode().strip()
    checks = driver.Checks()
    with tempfile.TemporaryDirectory() as directory:
        for r in range(rounds):
            sk = rng.randbytes(driver.SK)
            message = rng.randbytes(rng.randrange(301))
            ctx = b"" if r % 4 == 0 else rng.randbytes(rng.randrange(256))
            rnd = bytes(32) if r % 3 == 0 else rng.randbytes(32)
            keys = Keys(directory, f"k{r}", sk)
            mprime = driver.representative(message, ctx)
            expected = keys.mldsa_sign(mprime, rnd, deterministic=(r % 6 == 0)) + keys.ed448_sign(mprime)
            other_message = message + b"\x00"
            other_mprime = driver.representative(other_message, ctx)
            other = keys.mldsa_sign(other_mprime, rnd) + keys.ed448_sign(other_mprime)

            pk_hex, sig_hex = driver.answers(binary, [driver.public(sk), driver.sign(sk, rnd, message, ctx)])
            checks.expect(f"round {r}: the public key is OpenSSL's components'", pk_hex, keys.public.hex())
            checks.expect(f"round {r}: the signature is OpenSSL's components', byte for byte", sig_hex, expected.hex())
            if len(sig_hex) != 2 * SIG:
                continue
            sig = bytes.fromhex(sig_hex)
            pk = keys.public
            checks.expect(f"round {r}: OpenSSL verifies the ML-DSA half", keys.mldsa_verifies(mprime, sig[:MLDSA_SIG]), True)
            checks.expect(f"round {r}: OpenSSL verifies the Ed448 half", keys.ed448_verifies(mprime, sig[MLDSA_SIG:]), True)

            # Each a request whose answer must be `invalid`, but the first, which must be `valid`.
            rejected = [
                ("its own signature", pk, message, ctx, sig),
                ("a bit flipped in the ML-DSA half", pk, message, ctx, flip(sig, 0, MLDSA_SIG, rng)),
                ("a bit flipped in the Ed448 half", pk, message, ctx, flip(sig, MLDSA_SIG, SIG, rng)),
                ("the ML-DSA half of another message's signature", pk, message, ctx, other[:MLDSA_SIG] + sig[MLDSA_SIG:]),
                ("the Ed448 half of another message's signature", pk, message, ctx, sig[:MLDSA_SIG] + other[MLDSA_SIG:]),
                ("another message", pk, other_message, ctx, sig),
                ("the context with a byte added or removed", pk, message, ctx + b"\x01" if len(ctx) < 255 else ctx[:-1], sig),
                ("another context" if ctx else "a context of one byte", pk, message, b"" if ctx else b"\x00", sig),
                ("the signature truncated by one byte", pk, message, ctx, sig[:-1]),
                ("the signature extended by one byte", pk, message, ctx, sig + b"\x00"),
                ("the public key truncated by one byte", pk[:-1], message, ctx, sig),
                ("the halves' bytes in the other order", pk, message, ctx, sig[MLDSA_SIG:] + sig[:MLDSA_SIG]),
            ]
            ph = hashlib.shake_256(message).digest(64)
            wrong = [
                ("a label that differs in its last byte", driver.representative(message, ctx, label=LABEL[:-1] + b"7"), LABEL[:-1] + b"7", b""),
                ("another prefix", driver.representative(message, ctx, prefix=PREFIX[:-1] + b"4"), LABEL, b""),
                ("the context's length byte left out", PREFIX + LABEL + ctx + ph, LABEL, b""),
                ("PH giving 32 bytes", PREFIX + LABEL + bytes([len(ctx)]) + ctx + ph[:32], LABEL, b""),
                ("ML-DSA given no context", mprime, b"", b""),
                ("Ed448 given the Label as its context", mprime, LABEL, LABEL),
            ]
            for name, m2, mldsa_ctx, ed_ctx in wrong:
                composite = keys.mldsa_sign(m2, rnd, context=mldsa_ctx) + keys.ed448_sign(m2, context=ed_ctx)
                rejected.append((f"OpenSSL's composite with {name}", pk, message, ctx, composite))
            # A context of 256 bytes, which RFC 10073 §3.2 and §3.3 refuse at step 1. The last
            # composite signs the M' that a length byte wrapped to 0 would give, so that only the
            # length check can reject it.
            long_ctx = rng.randbytes(256)
            wrapped = PREFIX + LABEL + b"\x00" + long_ctx + ph
            wrapped_sig = keys.mldsa_sign(wrapped, rnd) + keys.ed448_sign(wrapped)
            requests = [driver.verify(p, m, c, s) for _, p, m, c, s in rejected]
            requests += [driver.sign(sk, rnd, message, long_ctx), driver.verify(pk, message, long_ctx, sig),
                         driver.verify(pk, message, long_ctx, wrapped_sig)]
            out = driver.answers(binary, requests)
            for i, ((name, *_), have) in enumerate(zip(rejected, out)):
                checks.expect(f"round {r}: {name}", have, "valid" if i == 0 else "invalid")
            checks.expect(f"round {r}: signing with a context of 256 bytes", out[-3], "context-too-long")
            checks.expect(f"round {r}: verifying the round's signature with a context of 256 bytes", out[-2], "invalid")
            checks.expect(f"round {r}: verifying, with a context of 256 bytes, a signature of the M' whose length "
                          "byte wraps to 0", out[-1], "invalid")
        boundary(binary, directory, rng, checks)
        for alg in EC_ALGS:
            for r in range(rounds):
                ecdsa_round(binary, alg, r, rng, directory, checks)
            ecdsa_boundary(binary, alg, directory, rng, checks)
            ecdsa_private_keys(binary, alg, directory, rng, checks)
    want = CHECKS_PER_ROUND * rounds + BOUNDARY_CHECKS + len(EC_ALGS) * (EC_CHECKS_PER_ROUND * rounds + BOUNDARY_CHECKS + EC_KEY_CHECKS)
    checks.finish(f"{version}, {rounds} rounds of each algorithm, the boundary contexts and the ECDSA private keys", want)


if __name__ == "__main__":
    main()
