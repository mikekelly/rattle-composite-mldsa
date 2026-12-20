"""The compositecli driver's protocol: malformed requests stop it with exit status 2, after
answering every request before them, and nothing else does.

    python3 -I tests/protocol.py bazel-bin/cli/compositecli

For each of the three algorithms, each malformed line is sent between two well-formed ones.
Among them: a private key, rnd, or (for ECDSA's `privatekey`) seed or d one byte short or long,
`-`, with an odd number of digits, or with a digit that is not hex; any field empty (no bytes
are `-`); a message, context, public key or signature with an odd number of digits or a digit
that is not hex; a field missing or extra; an unknown algorithm or request (`privatekey` for
Ed448 among them); two spaces, a leading or trailing space, a tab or a carriage return. A line
that more than one algorithm would send is sent once; there are MALFORMED. It also checks that
a public key of another length than the algorithm's, or a signature of another length than
Ed448's or than any that ECDSA's DER allows, is answered `invalid`, not stopped on; that `-`
stands for no bytes; that ECDSA's `privatekey` works; that empty lines are skipped, the last
line needs no newline, and hex may be upper case; and that a line that is not UTF-8 stops the
driver with exit status 1.
"""

import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
from driver import ALG  # noqa: E402

SK, RND, MSG, CTX = "11" * 89, "22" * 32, "3344", "55"
SEED, D = "33" * 32, "44" * 48
EC_SK = SEED + driver.ec_private_key(bytes.fromhex(D)).hex()
MALFORMED, EDGE = 249, 39


def malformed_lines(alg, sk, pk, sig, privatekey):
    def bad(value, fixed):
        out = [value[:-1], value[:-1] + "g", ""]
        if fixed:
            out += ["-", value[:-2], value + "00"]
        return out

    requests = [("public", [(sk, True)]),
                ("sign", [(sk, True), (RND, True), (MSG, False), (CTX, False)]),
                ("verify", [(pk, False), (MSG, False), (CTX, False), (sig, False)])]
    if privatekey:
        requests.append(("privatekey", [(SEED, True), (D, True)]))
    lines = []
    for word, fields in requests:
        values = [v for v, _ in fields]
        for i, (value, fixed) in enumerate(fields):
            for b in bad(value, fixed):
                lines.append(" ".join([word, alg] + values[:i] + [b] + values[i + 1:]))
        lines += [" ".join([word, alg] + values[:-1]), " ".join([word, alg] + values + [values[-1]]),
                  f"{word} {alg}", word, " ".join([word, "mldsa87-ed25519"] + values),
                  " ".join([word, alg.upper()] + values), word + "  " + alg + " " + " ".join(values),
                  " " + " ".join([word, alg] + values), " ".join([word, alg] + values) + " ",
                  word + "\t" + alg + " " + " ".join(values), " ".join([word, alg] + values) + "\r"]
    lines += [f"keygen {alg} {sk}", f"sign-ph {alg} {sk} {RND} {MSG} {CTX}"]
    if not privatekey:
        lines.append(f"privatekey {alg} {SEED} {D}")
    return lines


def edge_cases(alg, pk, sig, sig_any_length):
    """Well-formed requests and their answers."""
    edge = [
        (f"verify {alg} {pk} {MSG} {CTX} {sig}", "valid", "the signature verifies"),
        (f"verify {alg} {pk.upper()} {MSG} {CTX} {sig.upper()}", "valid", "upper-case hex"),
        (f"verify {alg} {pk[:-2]} {MSG} {CTX} {sig}", "invalid", "a public key one byte short"),
        (f"verify {alg} {pk}00 {MSG} {CTX} {sig}", "invalid", "a public key one byte long"),
        (f"verify {alg} {pk} {MSG} {CTX} {sig[:-2]}", "invalid", "a signature one byte short"),
        (f"verify {alg} {pk} {MSG} {CTX} {sig}00", "invalid", "a signature one byte long"),
        (f"verify {alg} - {MSG} {CTX} -", "invalid", "an empty public key and signature"),
        (f"verify {alg} {pk} {MSG} - {sig}", "invalid", "the signature with no context"),
    ]
    if sig_any_length:
        mldsa_sig, max_sig = sig_any_length
        edge += [(f"verify {alg} {pk} {MSG} {CTX} -", "invalid", "no signature"),
                 (f"verify {alg} {pk} {MSG} {CTX} {sig[:-208]}", "invalid", "the signature without its last 104 bytes"),
                 (f"verify {alg} {pk} {MSG} {CTX} {sig[:2 * mldsa_sig] + '00' * 7}", "invalid",
                  "ML-DSA's signature and 7 more bytes, one short of the shortest DER"),
                 (f"verify {alg} {pk} {MSG} {CTX} {(sig + '00' * max_sig)[:2 * max_sig + 2]}", "invalid",
                  "a signature one byte longer than the longest")]
    return edge


def main():
    binary = sys.argv[1]
    failures = []
    algs = [(ALG, SK, None)] + [(alg.name, EC_SK, (alg.mldsa_sig, alg.max_sig)) for alg in driver.EC_ALGS]
    bad, edge, goods = [], [], []
    for alg, sk, ecdsa in algs:
        good = f"public {alg} {sk}"
        pk = driver.answers(binary, [good])[0]
        sig = driver.answers(binary, [f"sign {alg} {sk} {RND} {MSG} {CTX}"])[0]
        goods.append((good, pk))
        bad += [(good, pk, line) for line in malformed_lines(alg, sk, pk, sig, ecdsa)]
        edge += edge_cases(alg, pk, sig, ecdsa)
        status, out = driver.run(binary, [f"sign {alg} {sk} {RND} - -"])
        if status != 0 or len(out) != 1 or not out[0] or any(c not in "0123456789abcdef" for c in out[0]):
            failures.append((f"{alg}: signing with `-` for the message and the context", "a signature", f"exit {status}"))
        if ecdsa:
            status, out = driver.run(binary, [f"privatekey {alg} {SEED} {D}"])
            if status != 0 or out != [EC_SK]:
                failures.append((f"{alg}: privatekey", EC_SK[:20], f"exit {status}, {out}"))
    bad += [(goods[0][0], goods[0][1], line) for line in ("x", " ")]
    # Some lines are the same for more than one algorithm (`sign` alone, or `public ALG`, which is
    # both the request without its field and the bare request): each is sent once.
    bad = list({line: (good, pk, line) for good, pk, line in reversed(bad)}.values())[::-1]
    driver.require(len(bad) == MALFORMED, f"{len(bad)} distinct malformed requests, not {MALFORMED}")
    for good, pk, line in bad:
        status, out = driver.run(binary, [good, line, good])
        if status != 2 or out != [pk]:
            failures.append((repr(line[:80]), "exit 2 after one answer", f"exit {status}, {len(out)} answers"))
    driver.require(len(edge) + 3 + 2 * len(driver.EC_ALGS) == EDGE,
                   f"{len(edge) + 3 + 2 * len(driver.EC_ALGS)} edge cases, not {EDGE}")
    status, out = driver.run(binary, ["", *[line for line, _, _ in edge], ""])
    if status != 0 or out != [want for _, want, _ in edge]:
        failures.append(("edge cases", [w for _, w, _ in edge], f"exit {status}, {out}"))
    good, pk = goods[0]
    proc = subprocess.run([binary], input=good, capture_output=True, text=True)
    if proc.returncode != 0 or proc.stdout != pk + "\n":
        failures.append(("no final newline", "exit 0 and one answer", f"exit {proc.returncode}"))
    status, out = driver.run(binary, [])
    if status != 0 or out != []:
        failures.append(("empty input", "exit 0", f"exit {status}, {out}"))
    proc = subprocess.run([binary], input=f"{good}\n".encode() + b"public \xff\n" + f"{good}\n".encode(),
                          capture_output=True)
    if proc.returncode != 1 or proc.stdout.decode().splitlines() != [pk]:
        failures.append(("a line that is not UTF-8", "exit 1 after one answer", f"exit {proc.returncode}"))
    for name, want, have in failures[:10]:
        print(f"FAIL {name}\n  want {str(want)[:72]}\n  got  {str(have)[:72]}")
    print(f"{len(bad)} malformed requests each stopped the driver with exit status 2; {EDGE} well-formed "
          f"edge cases and 1 input error; {len(failures)} failures")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
