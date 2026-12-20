"""The planted bugs of docs/PROOFS.md for SHA-256, as exact patches, applied to a DISPOSABLE copy
of the repository (CONVENTIONS.md; rattle-jose builds read this worktree, so it is never
planted); the shared checkout is refused:

    git -C ../rattle-sha2 worktree add --detach ../rattle-sha2-plant sha256
    cp user.bazelrc tools/b ../rattle-sha2-plant/ 2>/dev/null
    python3 -I tests/mutations256.py N ../rattle-sha2-plant
    (cd ../rattle-sha2-plant && tools/b build //fips180 //sha2)   # must fail: record what refuses it
    # what the tests alone notice: `python3 -I tests/mutations256.py unproved ../rattle-sha2-plant`
    # adds `proved = False,` to //cli:sha2cli there (a build that proves nothing); build
    # //cli:sha2cli there and run tests/cavp.py, acvp.py, differential.py (seeds 1 and 2) and
    # protocol.py on its bazel-bin/cli/sha2cli
    (cd ../rattle-sha2-plant && tools/b clean --expunge && bazel shutdown)
    git -C ../rattle-sha2 worktree remove --force ../rattle-sha2-plant

Each replacement must match exactly once, or nothing is written. Every bug is expected to fail
`tools/b build //fips180 //sha2`: M10 (in the twin) through the KATs of
fips180/lemmas/Kats256.antt, the others through a goal of sha2.

(Historical note: this campaign was first measured in place in this worktree under a marker file,
before the disposable-copy rule was enforced here; every bug was re-measured in a disposable copy
on 20 Dec 2026 for the final review, recorded in docs/PROOFS.md.)
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CODE = "sha2/src/hacl256.rt"
TWIN = "fips180/specs/Sha256.antt"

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
        raise SystemExit(f"usage: mutations256.py N DIR, N one of {list(BUGS)}, or `unproved DIR`")
    target = disposable(sys.argv[2])
    name, patches = BUGS[sys.argv[1]]
    apply(patches, target)
    print(f"planted bug {sys.argv[1]} in {target}: {name}")


if __name__ == "__main__":
    main()
