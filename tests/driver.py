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
