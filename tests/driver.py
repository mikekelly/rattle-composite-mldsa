"""Runs the compositecli driver, and what the composite algorithms share in the tests."""

import hashlib
import subprocess

ALG = "mldsa87-ed448"
PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA87-Ed448-SHAKE256"

# id-MLDSA87-Ed448-SHAKE256 (RFC 10073 §4, §6), in bytes.
MLDSA_PK, MLDSA_SEED, MLDSA_SIG = 2592, 32, 4627
ED_PK, ED_SK, ED_SIG = 57, 57, 114
PK, SK, SIG = MLDSA_PK + ED_PK, MLDSA_SEED + ED_SK, MLDSA_SIG + ED_SIG


def representative(message, ctx, label=LABEL, prefix=PREFIX):
    """M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHAKE256(M, 64) (RFC 10073 §2.2, §6), by Python's
    hashlib, independently of the code under test."""
    if len(ctx) > 255:
        raise ValueError(f"a context of {len(ctx)} bytes has no M'")
    return prefix + label + bytes([len(ctx)]) + ctx + hashlib.shake_256(message).digest(64)


def field(data):
    """Bytes as a protocol field: hex, or `-` for none."""
    return data.hex() if data else "-"


def run(binary, lines):
    """Sends the lines, and returns the exit status and the lines printed."""
    proc = subprocess.run([binary], input="".join(line + "\n" for line in lines),
                          capture_output=True, text=True)
    return proc.returncode, proc.stdout.splitlines()


def answers(binary, lines):
    """Answers to well-formed requests: one line each, and exit status 0."""
    status, out = run(binary, lines)
    if status != 0:
        raise SystemExit(f"FAIL: the driver exited with status {status} on well-formed input")
    if len(out) != len(lines):
        raise SystemExit(f"FAIL: {len(lines)} requests but {len(out)} answers")
    return out


def public(sk):
    return f"public {ALG} {sk.hex()}"


def sign(sk, rnd, message, ctx):
    return f"sign {ALG} {sk.hex()} {rnd.hex()} {field(message)} {field(ctx)}"


def verify(pk, message, ctx, sig):
    return f"verify {ALG} {field(pk)} {field(message)} {field(ctx)} {field(sig)}"


def require(condition, message):
    """Stops the run unless `condition` holds: unlike `assert`, also under `python3 -O`."""
    if not condition:
        raise SystemExit(f"FAIL: {message}")


class Checks:
    """Named expectations, counted; a failure, or a count other than the one expected, is
    reported and makes the run fail."""

    def __init__(self):
        self.count = 0
        self.failures = []

    def expect(self, name, have, want):
        self.count += 1
        if have != want:
            self.failures.append((name, want, have))

    def finish(self, summary, expected):
        if self.count != expected:
            self.failures.append(("the number of checks run", expected, self.count))
        for name, want, have in self.failures[:10]:
            print(f"FAIL {name}\n  want {str(want)[:72]}\n  got  {str(have)[:72]}")
        verdict = "all passed" if not self.failures else f"{len(self.failures)} failed"
        print(f"{summary}: {self.count} checks, {verdict}")
        raise SystemExit(1 if self.failures else 0)


# The ECDSA-P384 algorithms (RFC 10073 §4, §6): ML-DSA-65 or ML-DSA-87, and ECDSA on P-384 with
# SHA-384, with PH = SHA-512. tradSK is RFC 5915's ECPrivateKey of d, without the public key.
EC_HEAD = bytes.fromhex("303e0201010430")
EC_TAIL = bytes.fromhex("a00706052b81040022")
P384_N = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)


def ec_private_key(d):
    """RFC 5915's ECPrivateKey of the 48 octets d, with secp384r1's OID and no public key."""
    return EC_HEAD + d + EC_TAIL


class EcAlg:
    """One of the two ECDSA-P384 composite algorithms, and its requests."""

    def __init__(self, name, mldsa, label, mldsa_pk, mldsa_sig):
        self.name, self.mldsa, self.label = name, mldsa, label
        self.mldsa_pk, self.mldsa_sig = mldsa_pk, mldsa_sig
        self.pk, self.sk, self.max_sig = mldsa_pk + 97, 32 + 64, mldsa_sig + 104

    def representative(self, message, ctx, label=None, prefix=PREFIX, ph=None):
        """M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M), by Python's hashlib."""
        if len(ctx) > 255:
            raise ValueError(f"a context of {len(ctx)} bytes has no M'")
        ph = hashlib.sha512(message).digest() if ph is None else ph
        return prefix + (self.label if label is None else label) + bytes([len(ctx)]) + ctx + ph

    def public(self, sk):
        return f"public {self.name} {sk.hex()}"

    def sign(self, sk, rnd, message, ctx):
        return f"sign {self.name} {sk.hex()} {rnd.hex()} {field(message)} {field(ctx)}"

    def verify(self, pk, message, ctx, sig):
        return f"verify {self.name} {field(pk)} {field(message)} {field(ctx)} {field(sig)}"

    def privatekey(self, seed, d):
        return f"privatekey {self.name} {seed.hex()} {d.hex()}"


P65 = EcAlg("mldsa65-ecdsa-p384", "ML-DSA-65", b"COMPSIG-MLDSA65-ECDSA-P384-SHA512", 1952, 3309)
P87 = EcAlg("mldsa87-ecdsa-p384", "ML-DSA-87", b"COMPSIG-MLDSA87-ECDSA-P384-SHA512", 2592, 4627)
EC_ALGS = (P65, P87)
