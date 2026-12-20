"""Runs NIST CAVP's vectors through the sha2cli driver.

    python3 -I tests/cavp.py bazel-bin/cli/sha2cli

- SHAVS (shabytetestvectors.zip), for SHA-384 and SHA-512: every ShortMsg and LongMsg vector,
  by the one-shot function (`sha`) and again by the streaming type (`stream`), with the
  message cut into 1 to 6 random pieces, some empty; and each Monte Carlo test (`monte`), whose
  100 checkpoints must all agree. For SHA-256, which is one-shot only: every ShortMsg and
  LongMsg vector by `sha 256`, and its Monte Carlo test.
- HMAC (hmactestvectors.zip, HMAC.rsp), the sections [L=48] (HMAC-SHA-384) and [L=64]
  (HMAC-SHA-512): every vector, by `hmac`, compared on its first Tlen bytes, as the file's
  MACs are truncated to Tlen.
"""

import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import nist  # noqa: E402
from driver import answers, check, chunks, digest, hx, pieces  # noqa: E402


def main():
    binary = sys.argv[1]
    rng = random.Random(180)
    lines, wanted, labels = [], [], []
    for alg in ("384", "512"):
        for kind in ("ShortMsg", "LongMsg"):
            name = f"SHA{alg}{kind}.rsp"
            for record in nist.rsp(name):
                msg, md = nist.message(record), record["MD"]
                lines.append(f"sha {alg} {hx(msg)}")
                wanted.append(md)
                labels.append(f"{name} Len={record['Len']} one-shot")
                lines.append(f"stream {alg} {chunks(pieces(msg, rng))}")
                wanted.append(md)
                labels.append(f"{name} Len={record['Len']} streamed")
    sha256 = 0
    for kind in ("ShortMsg", "LongMsg"):
        name = f"SHA256{kind}.rsp"
        for record in nist.rsp(name):
            lines.append(f"sha 256 {hx(nist.message(record))}")
            wanted.append(record["MD"])
            labels.append(f"{name} Len={record['Len']} one-shot")
            sha256 += 1
    monte = []
    for alg in ("256", "384", "512"):
        name = f"SHA{alg}Monte.rsp"
        records = list(nist.rsp(name))
        seed = records[0]["Seed"]
        checkpoints = [r["MD"] for r in records if "MD" in r]
        assert len(checkpoints) == 100, name
        lines.append(f"monte {alg} {seed}")
        wanted.append(" ".join(checkpoints))
        labels.append(f"{name} (100 checkpoints)")
        monte.append(name)
    hmacs = 0
    for record in nist.rsp("HMAC.rsp"):
        alg = {"48": "384", "64": "512"}.get(record["L"])
        if alg is None:
            continue
        key, msg, tlen = bytes.fromhex(record["Key"]), bytes.fromhex(record["Msg"]), int(record["Tlen"])
        assert len(key) == int(record["Klen"])
        lines.append(f"hmac {alg} {hx(key)} {hx(msg)}")
        wanted.append(record["Mac"])
        labels.append(f"HMAC.rsp L={record['L']} Count={record['Count']} Klen={record['Klen']} Tlen={tlen}")
        hmacs += 1
    out = answers(binary, lines)
    # HMAC.rsp's MACs are the first Tlen bytes of a whole MAC.
    algs = {"48": "384", "64": "512"}
    out = [digest(o, algs[label.split("L=")[1].split()[0]])[: len(w)] if label.startswith("HMAC.rsp") else o
           for o, w, label in zip(out, wanted, labels)]
    print(f"SHAVS: {len(lines) - len(monte) - hmacs} hash requests ({sha256} of them SHA-256), "
          f"{len(monte)} Monte Carlo tests; HMAC.rsp: {hmacs} requests")
    check("CAVP", lines, wanted, out, labels)


if __name__ == "__main__":
    main()
