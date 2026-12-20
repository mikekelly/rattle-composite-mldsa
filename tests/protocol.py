"""The compositecli driver's protocol: malformed requests stop it with exit status 2, after
answering every request before them, and nothing else does.

    python3 -I tests/protocol.py bazel-bin/cli/compositecli

Each malformed line is sent between two well-formed ones. Among them: a private key or rnd one
byte short or long, `-`, with an odd number of digits, or with a digit that is not hex; any
field empty (no bytes are `-`); a message, context, public key or signature with an odd number
of digits or a digit that is not hex; a field missing or extra; an unknown algorithm or
request; two spaces, a leading or trailing space, a tab or a carriage return. The lines are
distinct, and there are MALFORMED of them. It also checks that a public key or signature of
another length than the algorithm's is answered `invalid`, not stopped on; that `-` stands for
no bytes; that empty lines are skipped, the last line needs no newline, and hex may be upper
case; and that a line that is not UTF-8 stops the driver with exit status 1.
"""

import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import driver  # noqa: E402
from driver import ALG  # noqa: E402

SK, RND, MSG, CTX = "11" * 89, "22" * 32, "3344", "55"
MALFORMED, EDGE = 72, 11


def malformed_lines(pk, sig):
    def bad(value, fixed):
        out = [value[:-1], value[:-1] + "g", ""]
        if fixed:
            out += ["-", value[:-2], value + "00"]
        return out

    requests = [("public", [(SK, True)]),
                ("sign", [(SK, True), (RND, True), (MSG, False), (CTX, False)]),
                ("verify", [(pk, False), (MSG, False), (CTX, False), (sig, False)])]
    lines = []
    for word, fields in requests:
        values = [v for v, _ in fields]
        for i, (value, fixed) in enumerate(fields):
            for b in bad(value, fixed):
                lines.append(" ".join([word, ALG] + values[:i] + [b] + values[i + 1:]))
        lines += [" ".join([word, ALG] + values[:-1]), " ".join([word, ALG] + values + [values[-1]]),
                  f"{word} {ALG}", word, " ".join([word, "mldsa87-ed25519"] + values),
                  " ".join([word, ALG.upper()] + values), word + "  " + ALG + " " + " ".join(values),
                  " " + " ".join([word, ALG] + values), " ".join([word, ALG] + values) + " ",
                  word + "\t" + ALG + " " + " ".join(values), " ".join([word, ALG] + values) + "\r"]
    lines += [f"keygen {ALG} {SK}", f"sign-ph {ALG} {SK} {RND} {MSG} {CTX}", "x", " "]
    # `public ALG` is both `public` with its one field missing and the bare request.
    return list(dict.fromkeys(lines))


def main():
    binary = sys.argv[1]
    good = f"public {ALG} {SK}"
    pk = driver.answers(binary, [good])[0]
    sig = driver.answers(binary, [f"sign {ALG} {SK} {RND} {MSG} {CTX}"])[0]
    failures = []
    bad = malformed_lines(pk, sig)
    driver.require(len(bad) == MALFORMED, f"{len(bad)} distinct malformed requests, not {MALFORMED}")
    for line in bad:
        status, out = driver.run(binary, [good, line, good])
        if status != 2 or out != [pk]:
            failures.append((repr(line[:80]), "exit 2 after one answer", f"exit {status}, {len(out)} answers"))
    # Well-formed edge cases.
    edge = [
        (f"verify {ALG} {pk} {MSG} {CTX} {sig}", "valid", "the signature verifies"),
        (f"verify {ALG} {pk.upper()} {MSG} {CTX} {sig.upper()}", "valid", "upper-case hex"),
        (f"verify {ALG} {pk[:-2]} {MSG} {CTX} {sig}", "invalid", "a public key one byte short"),
        (f"verify {ALG} {pk}00 {MSG} {CTX} {sig}", "invalid", "a public key one byte long"),
        (f"verify {ALG} {pk} {MSG} {CTX} {sig[:-2]}", "invalid", "a signature one byte short"),
        (f"verify {ALG} {pk} {MSG} {CTX} {sig}00", "invalid", "a signature one byte long"),
        (f"verify {ALG} - {MSG} {CTX} -", "invalid", "an empty public key and signature"),
        (f"verify {ALG} {pk} {MSG} - {sig}", "invalid", "the signature with no context"),
    ]
    driver.require(len(edge) + 3 == EDGE, f"{len(edge) + 3} edge cases, not {EDGE}")
    status, out = driver.run(binary, ["", *[line for line, _, _ in edge], ""])
    if status != 0 or out != [want for _, want, _ in edge]:
        failures.append(("edge cases", [w for _, w, _ in edge], f"exit {status}, {out}"))
    status, out = driver.run(binary, [f"sign {ALG} {SK} {RND} - -"])
    if status != 0 or len(out) != 1 or len(out[0]) != 2 * driver.SIG:
        failures.append(("signing with `-` for the message and the context", "a signature", f"exit {status}"))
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
    print(f"{len(bad)} malformed requests each stopped the driver with exit status 2; {len(edge) + 3} well-formed "
          f"edge cases and 1 input error; {len(failures)} failures")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
