"""Every HMAC-SHA-384 and HMAC-SHA-512 test of Wycheproof (testdata/wycheproof,
hmac_sha384_test.json and hmac_sha512_test.json, 174 tests each) through the sha2cli driver.

    python3 -I tests/wycheproof.py bazel-bin/cli/sha2cli

The driver computes the MAC; a test is passed when the MAC, truncated to the group's tagSize,
equals the test's tag exactly when Wycheproof calls the test "valid". The "invalid" tests have
a modified tag (flag ModifiedTag), which the MAC must not equal.
"""

import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from driver import answers, digest, hx  # noqa: E402

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "testdata", "wycheproof")


def main():
    binary = sys.argv[1]
    lines, tests = [], []
    for alg in ("384", "512"):
        with open(os.path.join(DATA, f"hmac_sha{alg}_test.json")) as f:
            data = json.load(f)
        for g in data["testGroups"]:
            for t in g["tests"]:
                lines.append(f"hmac {alg} {hx(bytes.fromhex(t['key']))} {hx(bytes.fromhex(t['msg']))}")
                tests.append((alg, g["tagSize"], t))
    out = answers(binary, lines)
    assert len(out) == len(tests)
    counts, bad = collections.Counter(), []
    for o, (alg, tag_bits, t) in zip(out, tests):
        agrees = digest(o, alg)[: tag_bits // 4] == t["tag"]
        counts[(alg, t["result"])] += 1
        if agrees != (t["result"] == "valid"):
            bad.append((alg, t))
    for alg, t in bad[:10]:
        print(f"FAIL HMAC-SHA-{alg} tcId {t['tcId']} ({t['result']}, {t['comment']})")
    summary = ", ".join(f"HMAC-SHA-{a} {r} {n}" for (a, r), n in sorted(counts.items()))
    print(f"Wycheproof: {len(tests) - len(bad)} of {len(tests)} tests pass ({summary})")
    if bad:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
