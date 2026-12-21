# SHA-256: proofs and planted bugs

What `sha2::sha256` rests on, and the bugs planted to check that its contract and its tests
are not vacuous. (SHA-384, SHA-512 and HMAC's planted bugs are in
[TESTING.md](TESTING.md#planted-bugs).)

## The proof

`bazel build //...` checks every goal of `sha2/src/hacl256.rt` and of `sha256` in
`sha2/src/lib.rt`, with no axiom, no `unproved`, no `proved = False`, no raised limit and no
claim that rests on a `prove!` statement. The contract is

```
pub fn sha256(data: &[u8], out: &mut [u8; 32])
    requires { length data.now ≤ 2 ^ 61 - 1 }
    ensures { out.new ≡ fips256.sha256 data.now }      // fips256: fips180/specs/Sha256.antt
```

| Step | Function | Answered in |
|---|---|---|
| A round is the twin's `shuffle_core_pre` | `shuffle_core` | `sha2/proofs/Round256.antt` (rotations: `Words256.antt`) |
| One step of the window is HACL*'s `ws_next_inner` | `ws_next`'s loop | `Schedule256.antt` |
| The window holds words 16i to 16i + 15 of the twin's schedule; 64 rounds; the final sum; the code's K_t are the twin's | `sha256_update` | `Block256.antt`, `Window256.antt`, `Bytes256.antt` |
| H^(0) is the twin's | `sha256_init` | the default tactic |
| Whole blocks are `update_multi` | `sha256_update_nblocks` | `Last256.antt` |
| The last bytes, 0x80, zeros and the 8-byte length in bits, in one block or two, are `update_multi` of the last bytes and the twin's `pad` | `sha256_update_last` | `Last256.antt`, `Padding256.antt` |
| The state as 32 big-endian bytes is `finish_md` | `sha256_finish` | the default tactic |
| The whole is the twin's `hash` | `hash_256`, `sha256` | `Hash256.antt`, `fips180/lemmas/Multi256.antt` (`hash-split`) |
| The twin's schedule is FIPS 180-4's recurrence (§6.2.2 step 1) | the twin | `fips180/lemmas/Schedule256.antt` |
| Nine known answers | the twin | `fips180/lemmas/Kats256.antt`, by `refl` |

The precondition is FIPS 180-4's bound, not a convenience: the proof of `sha256_update_last`
uses it to show that `totlen << 3` (a 64-bit shift) is the length in bits. A slice may be
longer (Rattle bounds a slice of bytes only by 2 · length < 2^64), so it cannot be dropped
without changing the result's type; bug M9b below shows a bug that only this part of the
proof can see.

## Planted bugs

**Re-measured in a disposable copy (20 December 2026, 22:58 UTC; final review finding 3).** Every
bug below was applied by `python3 -I tests/mutations256.py N ../rattle-sha2-plant` (the script now
`tests/mutations.py`, with the same labels) to a disposable
worktree at commit `1c948a0` (`git worktree add --detach ../rattle-sha2-plant`), never to the
working checkout, by `tests/replant256.py` (now `tests/replant.py`); checked there by
`tools/b build //fips180 //sha2`; then, with `proved = False` on `//cli:sha2cli` in the copy only,
tested by `tests/cavp.py`, `acvp.py`, `differential.py` (seeds 1 and 2) and `protocol.py`; the
copy and its output base were removed afterwards. The outcomes agree with the first measurement:
every bug fails the proof build, the same six code bugs fail the tests, and M9b passes every test:

| Bug | Proof build | CAVP / ACVP agree | differential seed 1 / 2 agree | protocol |
|---|---|---|---|---|
| M6 | fails (3329325298 expected, 3329325299 found) | 1,705 / 4,264 of 1,835 / 4,777 | 4,000 / 4,000 of 8,000 | 1 failure |
| M7 | fails (`hacl256-sha256_init` goal `returns`) | 1,705 / 4,264 | 4,000 / 4,000 | 1 failure |
| M8 | fails (the round's answer) | 1,705 / 4,264 | 4,000 / 4,000 | 1 failure |
| M9a | fails (`totlen * 2 ^ 0` is not the length in bits) | 1,706 / 4,264 | 4,062 / 4,052 | 1 failure |
| M9b | fails (7 expected, 8 found, in the last block) | **all agree** | **all agree** | 0 failures |
| M10 | fails (the KATs) | code unchanged | code unchanged | — |
| M11 | fails (`omega` at len = 56) | 1,833 / 4,773 | 7,656 / 7,622 | 0 failures |
| M12 | fails (9 expected, 10 found) | 1,705 / 4,264 | 4,000 / 4,000 | 1 failure |

**Re-measured again (21 December 2026, at `bd1ff57`, whose code is unchanged since `1c948a0`)** by
`tests/replant.py`, which now also runs `tests/wycheproof.py` and `rfc4231.py`: the same results
for every bug, to the request. Wycheproof and RFC 4231 test HMAC-SHA-384 and HMAC-SHA-512 only,
so they pass for every SHA-256 bug. The raw results are in
[plants-remeasured.jsonl](plants-remeasured.jsonl).

**First measurement (historical).** The table below records the first campaign, made the same day
in place in the working checkout with the marker file `PLANTING` present (other repositories
build against that checkout), before the disposable-copy rule was enforced here: applied by
`python3 -I tests/mutations256.py N`, checked by `tools/b build --keep_going //fips180 //sha2`,
then, with `proved = False` added to `//cli:sha2cli` (never committed), tested by
`tests/cavp.py`, `acvp.py`, `protocol.py` and `differential.py` (4,000 requests and 4,000 SHA-256
requests, seeds 1 and 2), and restored with `git checkout -- fips180 sha2 cli`. None was caught by
neither.

| Bug | Where | Caught by |
|---|---|---|
| **M6 (mandatory) a round constant changed**: K_63 = 0xc67178f2 made 0xc67178f3 | `sha2/src/hacl256.rt`, `k224_256` | **proof**: `Block256.antt:53` (the code's K_t is no longer the twin's: 3329325298 expected, 3329325299 found); **tests**: CAVP 130 of 1,835 requests fail (all 129 SHA-256 vectors and its Monte Carlo test), ACVP 513 of 4,777 (all SHA2-256 AFT and its MCT), protocol (the SHA-256 group), differential 4,000 of 8,000 for each seed (every SHA-256 request) |
| M7, an initial value changed: H_7^(0) = 0x5be0cd19 made 0x5be0cd18 | `sha2/src/hacl256.rt`, `h256` | **proof**: `hacl256-sha256_init`'s goal `returns` left open (`hacl256.rt:97`); **tests**: as M6 |
| M8, a rotation amount changed in Σ1: ROTR^6 made ROTR^7 (`e0 << 25 \| e0 >> 7`) | `sha2/src/hacl256.rt`, `shuffle_core` | **proof**: `Round256.antt:25` (the round is no longer `shuffle_core_pre`); **tests**: as M6 |
| M9a, the length field in bytes, not bits: `totlen << 3` made `totlen << 0` | `sha2/src/hacl256.rt`, `sha256_update_last` | **proof**: `Last256.antt:82` (`totlen * 2 ^ 0 % 2 ^ 64` is not the length in bits); **tests**: CAVP 129 (every SHA-256 request but the empty message, whose length is 0 either way), ACVP 513, protocol, differential 3,938 and 3,948 |
| M9b, the length field written as 7 bytes: the low 7 bytes of the 64-bit length in bits copied into the last 7 bytes of the block, its top byte left 0 | `sha2/src/hacl256.rt`, `sha256_update_last` | **proof only**: `Last256.antt:62` (the block is no longer the twin's padding: it differs for messages of 2^53 bytes or more, whose length in bits has a non-zero top byte). **Tests: none fails** (all 1,835, 4,777 and 16,000 agree, and the protocol test passes): no test can pass a message of 8 PiB. This is the case the precondition and the proof are for. |
| M11, a padding length: one block when len + 8 ≤ 64, so that a message whose last block holds 56 bytes has its 0x80 overwritten by the length | `sha2/src/hacl256.rt`, `sha256_update_last` | **proof**: `Last256.antt:66` (`omega` finds len = 56 with one block); **tests**: CAVP 2 (ShortMsg Len = 448, LongMsg Len = 32192), ACVP 4, differential 344 and 378; the protocol test passed |
| M12, the message schedule reading W_{t−6} for W_{t−7} (`(i0 + 10) % 16` for `(i0 + 9) % 16`) | `sha2/src/hacl256.rt`, `ws_next` | **proof**: `Schedule256.antt:23` (9 expected, 10 found); **tests**: as M6 |
| M10, the twin's `k224_256` entry K_63 changed (0xc67178f2 made 0xc67178f3), the code unchanged | `fips180/specs/Sha256.antt` | **KATs**: all nine theorems of `fips180/lemmas/Kats256.antt` refused by the kernel (`bazel build //fips180` fails, so `//sha2` is not reached). The tests do not apply: the code is unchanged. |

The labels are those of `tests/mutations.py` (`mutations256.py` until 21 December 2026); M6 is the mandatory planted bug of this
work's plan, "a SHA-256 round constant changed".
