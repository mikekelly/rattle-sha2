"""Runs NIST ACVP's SHA-2 and HMAC vectors (testdata/acvp) through the sha2cli driver.

    python3 -I tests/acvp.py bazel-bin/cli/sha2cli            # add --ldt for the large ones

- SHA2-384 and SHA2-512: each AFT test whose message is whole bytes, by the one-shot function
  and again by the streaming type with the message cut into random pieces. All 1,024 of
  SHA2-512's are; 132 of SHA2-384's 1,024 are, and the other 892 are messages of a number of
  bits that is not a multiple of 8, which this byte-oriented library cannot take (FIPS 180-4
  allows them, and so does ACVP's bit-oriented mode); those are skipped, and counted; the MCT test, 100 checkpoints: SHA2-384's is
  the "standard" Monte Carlo test, which is SHAVS's, and SHA2-512's the "alternate" one, whose
  messages are cut or padded with zeros to the seed's length (379 bytes here); and, with --ldt, the four LDT tests of each,
  messages of 1, 2, 4 and 8 GiB that repeat 8 bytes, fed to the streaming type 1 MiB at a time
  (the last two pass 2^32 bytes). Without --ldt those eight are skipped, and the test says so.
- HMAC-SHA2-384 and HMAC-SHA2-512: each AFT test (975 each), compared on the first macLen
  bits, as ACVP's MACs are truncated to macLen.
- SHA2-256, which is one-shot only: each of its 512 AFT tests by `sha 256`, and its MCT test
  (the "alternate" one, by `monte-alt 256`). Its four LDT tests (1 to 8 GiB) are not run: they
  need the streaming SHA-256, which is not ported, or a whole message of up to 8 GiB in memory.
  They are counted as skipped.
"""

import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from driver import answers, check, chunks, digest, hx, pieces  # noqa: E402

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "testdata", "acvp")


def load(name):
    with open(os.path.join(DATA, name)) as f:
        return json.load(f)


def groups(name):
    """(prompt group, {tcId: expected}) for each test group of one algorithm."""
    prompt = load(f"{name}-1.0-prompt.json")
    results = load(f"{name}-1.0-expectedResults.json")
    expected = {g["tgId"]: {t["tcId"]: t for t in g["tests"]} for g in results["testGroups"]}
    for g in prompt["testGroups"]:
        yield g, expected[g["tgId"]]


def main():
    binary = sys.argv[1]
    ldt = "--ldt" in sys.argv[2:]
    rng = random.Random(4231)
    lines, wanted, labels, macs = [], [], [], {}
    skipped = bits = ldt256 = 0
    for g, expected in groups("SHA2-256"):
        for t in g["tests"]:
            want = expected[t["tcId"]]
            label = f"SHA2-256 {g['testType']} tcId {t['tcId']}"
            if g["testType"] == "AFT":
                if t["len"] % 8:
                    bits += 1
                    continue
                msg = bytes.fromhex(t["msg"])[: t["len"] // 8]
                lines.append(f"sha 256 {hx(msg)}")
                wanted.append(want["md"].lower())
                labels.append(label + " one-shot")
            elif g["testType"] == "MCT":
                assert g["mctVersion"] in ("standard", "alternate") and t["len"] % 8 == 0
                seed = bytes.fromhex(t["msg"])[: t["len"] // 8]
                command = "monte" if g["mctVersion"] == "standard" else "monte-alt"
                lines.append(f"{command} 256 {hx(seed)}")
                wanted.append(" ".join(r["md"].lower() for r in want["resultsArray"]))
                labels.append(label)
            else:
                assert g["testType"] == "LDT"
                ldt256 += 1
    for alg in ("384", "512"):
        for g, expected in groups(f"SHA2-{alg}"):
            for t in g["tests"]:
                want = expected[t["tcId"]]
                label = f"SHA2-{alg} {g['testType']} tcId {t['tcId']}"
                if g["testType"] == "AFT":
                    if t["len"] % 8:
                        bits += 1
                        continue
                    msg = bytes.fromhex(t["msg"])[: t["len"] // 8]
                    lines += [f"sha {alg} {hx(msg)}", f"stream {alg} {chunks(pieces(msg, rng))}"]
                    wanted += [want["md"].lower()] * 2
                    labels += [label + " one-shot", label + " streamed"]
                elif g["testType"] == "MCT":
                    assert g["mctVersion"] in ("standard", "alternate") and t["len"] % 8 == 0
                    seed = bytes.fromhex(t["msg"])[: t["len"] // 8]
                    command = "monte" if g["mctVersion"] == "standard" else "monte-alt"
                    lines.append(f"{command} {alg} {hx(seed)}")
                    wanted.append(" ".join(r["md"].lower() for r in want["resultsArray"]))
                    labels.append(label)
                elif g["testType"] == "LDT":
                    big = t["largeMsg"]
                    assert big["expansionTechnique"] == "repeating" and big["contentLength"] == 64
                    if not ldt:
                        skipped += 1
                        continue
                    content = bytes.fromhex(big["content"])
                    mib = content * (2 ** 20 // len(content))
                    count, rest = divmod(big["fullLength"] // 8, len(mib))
                    assert rest == 0
                    lines.append(f"repeat {alg} {mib.hex()} {count}")
                    wanted.append(want["md"].lower())
                    labels.append(f"{label} ({big['fullLength'] // 8 // 2 ** 30} GiB)")
        for g, expected in groups(f"HMAC-SHA2-{alg}"):
            assert g["testType"] == "AFT"
            for t in g["tests"]:
                key, msg = bytes.fromhex(t["key"]), bytes.fromhex(t["msg"])
                assert len(key) * 8 == g["keyLen"] and len(msg) * 8 == g["msgLen"]
                lines.append(f"hmac {alg} {hx(key)} {hx(msg)}")
                wanted.append(expected[t["tcId"]]["mac"].lower())
                labels.append(f"HMAC-SHA2-{alg} tcId {t['tcId']} keyLen {g['keyLen']} macLen {g['macLen']}")
                macs[len(lines) - 1] = (alg, g["macLen"] // 4)
    out = answers(binary, lines)
    out = [digest(o, macs[i][0])[: macs[i][1]] if i in macs else o for i, o in enumerate(out)]
    print(f"skipped {bits} AFT tests whose messages are not whole bytes")
    print(f"skipped {ldt256} SHA2-256 LDT tests: streaming SHA-256 is not ported")
    if skipped:
        print(f"skipped {skipped} LDT tests (1 to 8 GiB); run with --ldt for them")
    check("ACVP", lines, wanted, out, labels)


if __name__ == "__main__":
    main()
