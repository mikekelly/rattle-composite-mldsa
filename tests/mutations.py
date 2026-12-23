"""The planted bugs of docs/TESTING.md, as exact patches: applies bug N to the working tree.

    # Start with a clean tree.
    python3 -I tests/mutations.py N
    bazel build //composite_mldsa //cli:compositecli
    git restore -- composite_mldsa cli

Each replacement must match exactly once, or nothing is written. The proof should fail
except for bug 6. Bug 14 changes the same code as bug 10 and also changes the reader's
specification. It tests only the canonical encoding proof.

The original runtime measurements for bugs 1–13 used the earlier test suite and
temporary builds without proofs. See docs/TESTING.md and this script at e268538.
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALG = "composite_mldsa/src/mldsa87_ed448.rt"
COMBINER = "composite_mldsa/src/combiner.rt"
CLI = "cli/src/main.rt"
EC = "composite_mldsa/src/ecdsa_p384.rt"
SPEC = "composite_mldsa/specs/Lib.antt"
P65 = "composite_mldsa/src/mldsa65_ecdsa_p384.rt"

BUGS = {
    1: ("The Label's last octet changed (\"...SHAKE257\")",
        [(ALG, "    65, 75, 69, 50, 53, 54,\n];", "    65, 75, 69, 50, 53, 55,\n];")]),
    2: ("The context's length octet left out of M'",
        [(COMBINER, "    out.push(context.len() as u8);\n", "")]),
    3: ("The signature's halves swapped (edSig ‖ mldsaSig)",
        [(ALG, "    let (front, back) = signature.split_at_mut(4627);\n"
               "    front.copy_from_slice(mldsa_sig);\n"
               "    back.copy_from_slice(&ed_sig);",
               "    let (front, back) = signature.split_at_mut(114);\n"
               "    front.copy_from_slice(&ed_sig);\n"
               "    back.copy_from_slice(mldsa_sig);")]),
    4: ("PH of 32 octets",
        [(ALG, "    let mut ph = [0u8; 64];\n    sha3::shake256(message, &mut ph);",
               "    let mut ph = [0u8; 32];\n    sha3::shake256(message, &mut ph);")]),
    5: ("Ed448 given the Label as its context",
        [(ALG, "    let ed_ok = ed448::sign(&ed_secret, mprime, &[], &mut ed_sig);",
               "    let ed_ok = ed448::sign(&ed_secret, mprime, &LABEL, &mut ed_sig);")]),
    6: ("`verify` passes `true` for ML-DSA's verdict",
        [(ALG, "    assemble_verdict(mldsa_ok, public, mprime.as_slice(), signature)",
               "    assemble_verdict(true, public, mprime.as_slice(), signature)")]),
    7: ("`verify` without its check that the context is at most 255 octets",
        [(ALG, "    if context.len() > 255 {\n        return false;\n    }\n", "")]),
    8: ("The driver without its check that a field has the right length",
        [(CLI, "        if bytes.len() != N {\n            return None;\n        }\n", "")]),
    9: ("`sign` refusing a context of 255 octets",
        [(ALG, "    if context.len() > 255 {\n        *signature = [0u8; 4741];",
               "    if context.len() > 254 {\n        *signature = [0u8; 4741];")]),
    10: ("The ECPrivateKey's last octet not checked",
         [(EC, "        & (key[63] == 34u8);", ";")]),
    11: ("ECDSA given M' without its Prefix",
         [(EC, "    if !p384::ecdsa::sign(&d, message, &mut raw) {",
               "    if !p384::ecdsa::sign(&d, message.split_at(32).1, &mut raw) {")]),
    12: ("ML-DSA-65's composite always 104 octets after ML-DSA's signature, whatever the DER's length",
         [(P65, "    *signature_length = 3309 + der_length;", "    *signature_length = 3309 + 104;")]),
    13: ("ML-DSA-65's `verify` without its check that the signature's length is in [3317, 3413]",
         [(P65, "    if signature.len() < 3317 || signature.len() > 3413 {\n        return false;\n    }\n", "")]),
    14: ("The ECPrivateKey's last octet omitted from both scalar and ec_private_key_ok",
         [(EC, "        & (key[63] == 34u8);", ";"),
          (SPEC, "  && eqb (get_or k 63 0) 34\n", "")]),
}


def main():
    if len(sys.argv) != 2 or not sys.argv[1].isdigit() or int(sys.argv[1]) not in BUGS:
        raise SystemExit(f"usage: mutations.py N, N one of {sorted(BUGS)}")
    name, patches = BUGS[int(sys.argv[1])]
    texts = {}
    for path, old, new in patches:
        text = texts.get(path) or (ROOT / path).read_text()
        if text.count(old) != 1:
            raise SystemExit(f"bug {sys.argv[1]}: the text to replace occurs {text.count(old)} times in {path}")
        texts[path] = text.replace(old, new)
    for path, text in texts.items():
        (ROOT / path).write_text(text)
    print(f"planted bug {sys.argv[1]}: {name}")


if __name__ == "__main__":
    main()
