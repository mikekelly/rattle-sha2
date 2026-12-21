"""The planted bugs of docs/PROOFS.md (SHA-256) and docs/TESTING.md (SHA-384, SHA-512 and HMAC), as
exact patches, applied to a DISPOSABLE copy of the repository (other repositories may build
against this checkout, so it is never planted); the shared checkout is refused. From the
repository's root:

    git worktree add --detach ../rattle-sha2-plant
    cp user.bazelrc ../rattle-sha2-plant/ 2>/dev/null
    python3 -I tests/mutations.py N ../rattle-sha2-plant
    (cd ../rattle-sha2-plant && tools/b build //fips180 //sha2)   # must fail: record what refuses it
    # what the tests alone notice: `python3 -I tests/mutations.py unproved ../rattle-sha2-plant`
    # adds `proved = False,` to //cli:sha2cli there (a build that proves nothing); build
    # //cli:sha2cli there and run tests/cavp.py, acvp.py, wycheproof.py, rfc4231.py,
    # differential.py (seeds 1 and 2) and protocol.py on its bazel-bin/cli/sha2cli
    (cd ../rattle-sha2-plant && tools/b clean --expunge && bazel shutdown)
    git worktree remove --force ../rattle-sha2-plant

tests/replant.py does all of this for a list of bugs and writes one JSON line per bug.

Each replacement must match exactly once, or nothing is written. Every bug is expected to fail
`tools/b build //fips180 //sha2`: M10 (in the twin) through the KATs of
fips180/lemmas/Kats256.antt, the others through a goal of sha2. M6 to M12 are SHA-256's; K79 to
SCHED are SHA-384, SHA-512 and HMAC's, each in the code alone, as first planted by hand.

(Historical note: this script was tests/mutations256.py, with SHA-256's bugs only, until 21 Dec
2026. Those were first measured in place in the working checkout under a marker file, before the
disposable-copy rule was enforced here; every one was re-measured in a disposable copy on 20 Dec
2026 for the final review, recorded in docs/PROOFS.md.)
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CODE = "sha2/src/hacl256.rt"
TWIN = "fips180/specs/Sha256.antt"
CODE512 = "sha2/src/hacl.rt"
HMAC = "sha2/src/hmac.rt"

BUGS = {
    "M6": ("a round constant changed: K_63 = 0xc67178f2 made 0xc67178f3, in the code",
           [(CODE, "    0xc67178f2u32,\n", "    0xc67178f3u32,\n")]),
    "M7": ("an initial value changed: H_7^(0) = 0x5be0cd19 made 0x5be0cd18, in the code",
           [(CODE, "    0x5be0cd19u32,\n", "    0x5be0cd18u32,\n")]),
    "M8": ("a rotation amount changed in Σ1: ROTR^6 made ROTR^7 (`e0 << 25 | e0 >> 7`)",
           [(CODE, "(e0 << 26u32 | e0 >> 6u32)", "(e0 << 25u32 | e0 >> 7u32)")]),
    "M9a": ("the length field in bytes, not bits: `totlen << 3` made `totlen << 0`",
            [(CODE, "let total_len_bits: u64 = totlen << 3u32;", "let total_len_bits: u64 = totlen << 0u32;")]),
    "M9b": ("the length field written as 7 bytes: only the low 7 bytes of the 64-bit length are "
            "copied, into the last 7 bytes of the block, so its top byte stays 0",
            [(CODE, "last[fin - 8usize..fin].copy_from_slice(&totlen_buf[0usize..8usize]);",
              "last[fin - 7usize..fin].copy_from_slice(&totlen_buf[1usize..8usize]);")]),
    "M10": ("the twin's k224_256 entry K_63 changed (0xc67178f2 made 0xc67178f3), the code unchanged",
            [(TWIN, "0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2\n", "0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f3\n")]),
    "M11": ("a padding length: one block when len + 8 ≤ 64, so that a message whose last block "
            "holds 56 bytes has its 0x80 overwritten by the length",
            [(CODE, "if len + 8usize + 1usize <= 64usize", "if len + 8usize <= 64usize")]),
    "M12": ("the message schedule reading W_{t−6} for W_{t−7}",
            [(CODE, "let t7: u32 = ws[((i0 + 9u32) % 16u32) as usize];", "let t7: u32 = ws[((i0 + 10u32) % 16u32) as usize];")]),
    "K79": ("SHA-384/512's round constant K_79 changed in its last digit (0x6c44198c4a475817 made ...818)",
            [(CODE512, "    0x6c44198c4a475817u64,\n", "    0x6c44198c4a475818u64,\n")]),
    "SIGMA1": ("SHA-384/512's Σ1: ROTR^14 made ROTR^15 (`e0 << 49 | e0 >> 15`)",
               [(CODE512, "(e0 << 50u32 | e0 >> 14u32)", "(e0 << 49u32 | e0 >> 15u32)")]),
    "PAD": ("SHA-384/512's padding length: one block when len + 16 ≤ 128, so that a message whose last "
            "block holds 112 bytes has its 0x80 overwritten by the length",
            [(CODE512, "if len + 16usize + 1usize <= 128usize", "if len + 16usize <= 128usize")]),
    "STREAM": ("a streaming off-by-one: `update` tests `chunk_len < 128 - sz` for a piece that fits the "
               "buffer, so a piece that exactly fills a partly full buffer goes to the third case, which "
               "processes the buffer at once, and `digest` processes it again",
               [(CODE512, "        if chunk_len <= 128usize - sz {\n", "        if chunk_len < 128usize - sz {\n")]),
    "HMACKEY": ("HMAC-SHA-384's key padding: `key_len < 128`, so that a key of exactly 128 bytes is hashed",
                [(HMAC, "if key_len <= 128usize { key_len } else { 48usize }",
                  "if key_len < 128usize { key_len } else { 48usize }"),
                 (HMAC, "    if key_len <= 128usize {\n        zeroes.0[0usize..key_len].copy_from_slice(&key[0usize..key_len])\n"
                        "    } else {\n        hash_sha2::hash_384(zeroes.0, key)",
                  "    if key_len < 128usize {\n        zeroes.0[0usize..key_len].copy_from_slice(&key[0usize..key_len])\n"
                  "    } else {\n        hash_sha2::hash_384(zeroes.0, key)")]),
    "H7": ("SHA-512's H_7^(0) changed in its last digit (0x5be0cd19137e2179 made ...2178)",
           [(CODE512, "    0x5be0cd19137e2179u64,\n", "    0x5be0cd19137e2178u64,\n")]),
    "SCHED": ("SHA-384/512's message schedule reading W_{t−6} for W_{t−7}",
              [(CODE512, "let t7: u64 = ws[((i0 + 9u32) % 16u32) as usize];", "let t7: u64 = ws[((i0 + 10u32) % 16u32) as usize];")]),
}

UNPROVED = [("cli/BUILD.bazel", '    name = "sha2cli",\n', '    name = "sha2cli",\n    proved = False,\n')]


def disposable(arg):
    """The disposable copy named on the command line; never the shared checkout."""
    target = pathlib.Path(arg).resolve()
    if target == ROOT or not (target / CODE).is_file():
        raise SystemExit(f"DIR must be a disposable copy of the repository, not the shared checkout: {target}")
    return target


def apply(patches, target):
    texts = {}
    for path, old, new in patches:
        text = texts.get(path) or (target / path).read_text()
        if text.count(old) != 1:
            raise SystemExit(f"the text to replace occurs {text.count(old)} times in {path}: {old!r}")
        texts[path] = text.replace(old, new)
    for path, text in texts.items():
        (target / path).write_text(text)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "unproved":
        apply(UNPROVED, disposable(sys.argv[2]))
        print("added proved = False to //cli:sha2cli in the disposable copy")
        return
    if len(sys.argv) != 3 or sys.argv[1] not in BUGS:
        raise SystemExit(f"usage: mutations.py N DIR, N one of {list(BUGS)}, or `unproved DIR`")
    target = disposable(sys.argv[2])
    name, patches = BUGS[sys.argv[1]]
    apply(patches, target)
    print(f"planted bug {sys.argv[1]} in {target}: {name}")


if __name__ == "__main__":
    main()
