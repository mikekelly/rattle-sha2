"""Differential tests of the sha2cli driver against Python's hashlib and hmac (OpenSSL).

    python3 -I tests/differential.py bazel-bin/cli/sha2cli [COUNT] [SEED]

COUNT random requests (default 4,000), from a seeded generator (default seed 1), and then, as
many again, one-shot SHA-256 requests, whose lengths cluster near SHA-256's padding
boundaries (0, 55, 56, 63 and 64 bytes past a block of 64, and multiples of 64) as well as at
random up to 1,000 bytes. Message
lengths cluster near the padding's boundaries: 0, 111 and 112 bytes past a block (where the
padding needs a second block), and multiples of 128, as well as at random up to a few blocks.
Each request picks one of:
- `sha`: the one-shot function;
- `stream`: a new `Sha384` or `Sha512`, with the message cut into random pieces, some empty,
  and some pieces that fill the buffer exactly or cross several blocks;
- `steps`: the same, with a `digest` after each `update`, each of which must be the hash of the
  message so far (so `digest` must leave the state as it was);
- `reset`: the same as `stream`, on a state that absorbed 200 bytes, gave a digest, and was
  then reset;
- `hmac`: a random key of 0 to 300 bytes, with lengths near 128 (where keys start being
  hashed) and the digest lengths, and a random message.
"""

import hashlib
import hmac
import random
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from driver import answers, check, chunks, hx  # noqa: E402

ALGS = {"384": hashlib.sha384, "512": hashlib.sha512}


def length256(rng):
    kind = rng.random()
    if kind < 0.5:
        return rng.randint(0, 8) * 64 + rng.choice([0, 1, 54, 55, 56, 57, 62, 63])
    if kind < 0.6:
        return rng.choice([0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129])
    return rng.randint(0, 1000)


def length(rng):
    kind = rng.random()
    if kind < 0.5:
        return rng.randint(0, 4) * 128 + rng.choice([0, 1, 110, 111, 112, 113, 127])
    if kind < 0.6:
        return rng.choice([0, 1, 127, 128, 129, 255, 256, 257])
    return rng.randint(0, 1000)


def cut(data, rng):
    """Pieces: at random, or a first piece that fills a block exactly, or big pieces."""
    kind = rng.random()
    if kind < 0.3 and len(data) >= 128:
        first = rng.choice([128, 127, 129, 1, 256, 255])
        cuts = [min(first, len(data))]
        cuts += sorted(rng.randint(cuts[0], len(data)) for _ in range(rng.randint(0, 3)))
    else:
        cuts = sorted(rng.randint(0, len(data)) for _ in range(rng.randint(0, 6)))
    bounds = [0] + cuts + [len(data)]
    return [data[a:b] for a, b in zip(bounds, bounds[1:])]


def junk():
    """The driver's 200 bytes for `reset`: 5, 18, 31, and so on, mod 256."""
    return bytes((5 + 13 * i) % 256 for i in range(200))


def main():
    binary = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 4000
    rng = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    assert len(junk()) == 200
    lines, wanted, labels = [], [], []
    kinds = {}
    for n in range(count):
        alg = rng.choice(["384", "512"])
        h = ALGS[alg]
        msg = rng.randbytes(length(rng))
        kind = rng.choice(["sha", "stream", "steps", "reset", "hmac"])
        kinds[kind] = kinds.get(kind, 0) + 1
        if kind == "sha":
            lines.append(f"sha {alg} {hx(msg)}")
            wanted.append(h(msg).hexdigest())
        elif kind in ("stream", "reset"):
            lines.append(f"{kind} {alg} {chunks(cut(msg, rng))}")
            wanted.append(h(msg).hexdigest())
        elif kind == "steps":
            parts = cut(msg, rng)
            lines.append(f"steps {alg} {chunks(parts)}")
            sofar, digests = b"", []
            for p in parts:
                sofar += p
                digests.append(h(sofar).hexdigest())
            wanted.append(" ".join(digests))
        else:
            klen = rng.choice([0, 1, 47, 48, 63, 64, 127, 128, 129, 130, 255, 256, rng.randint(0, 300)])
            key = rng.randbytes(klen)
            lines.append(f"hmac {alg} {hx(key)} {hx(msg)}")
            wanted.append(hmac.new(key, msg, h).hexdigest())
        labels.append(f"request {n} ({kind} {alg}, {len(msg)} bytes)")
    for n in range(count):
        msg = rng.randbytes(length256(rng))
        lines.append(f"sha 256 {hx(msg)}")
        wanted.append(hashlib.sha256(msg).hexdigest())
        labels.append(f"request {count + n} (sha 256, {len(msg)} bytes)")
    kinds["sha 256"] = count
    out = answers(binary, lines)
    print("requests: " + ", ".join(f"{k} {v}" for k, v in sorted(kinds.items())))
    check("differential", lines, wanted, out, labels)


if __name__ == "__main__":
    main()
