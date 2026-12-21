# Claims

What rattle-sha2 claims, with the status of each claim and where it is established. The
[README](../README.md) summarises this page; this is the full statement.

- [How the claims count](#how-the-claims-count)
- [The contracts](#the-contracts)
- [The claims table](#the-claims-table)
- [What is not claimed](#what-is-not-claimed)
- [What to trust](#what-to-trust)

The tests, what no test reaches, and the planted bugs are in [TESTING.md](TESTING.md).

## How the claims count

Each library below passes Rattle's proof check and declares no axioms. The library's MIR is
proved to satisfy its functional contracts: in Rattle, contracts are proved of MIR. Some checks
run only on a whole program, so a library's contracts count once a proved program uses them
(the threat model's
["Unlinked libraries"](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md#known-holes)).
The test driver, `cli/sha2cli`, is such a program. It calls every public function of `sha2`,
and its verdict links the library into a whole program whose MIR has no undefined behavior for
any input, and whose executable refines that MIR, by Rattle's
[backend theorem](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/refinement/README.md),
under Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md):
every fair run of the executable corresponds to a fair run of its MIR, unless the process is
killed. The program's system calls agree, apart from the runtime's own calls for memory,
threads and waiting. Aborts for lack of a resource are allowed, including a stack overflow at
any call. That executable is the one that the tests run. The driver's own
behavior, from request to response, has no functional contract; the tests check it.

## The contracts

The contracts, in `sha2/src/lib.rt`, name the twin's functions (`fips` is
`fips180/specs/Sha2.antt`, `fips256` is `fips180/specs/Sha256.antt`, `hmac_spec` is
`fips180/specs/Hmac.antt`):

```
sha256           requires { length data.now ≤ 2 ^ 61 - 1 }
                 ensures { out.new ≡ fips256.sha256 data.now }
sha384           ensures { out.new ≡ fips.sha384 data.now }
sha512           ensures { out.new ≡ fips.sha512 data.now }
hmac_sha384      ensures { out.new ≡ hmac_spec.hmac_sha384 key.now data.now }
hmac_sha512      ensures { out.new ≡ hmac_spec.hmac_sha512 key.now data.now }

Sha384::new      ensures { specs.Absorbed fips.SHA2_384 result.state [] }
Sha384::update   ensures fits { (result ≡ true) ↔ (self.old.state.total_len + length data.now < 2 ^ 64) }
                 ensures kept { result ≡ false → self.new ≡ self.old }
                 ensures absorbs { (m : List ℕ) → result ≡ true →
                     specs.Absorbed fips.SHA2_384 self.old.state m →
                     specs.Absorbed fips.SHA2_384 self.new.state (m ++ data.now) }
Sha384::digest   ensures { (m : List ℕ) → specs.Absorbed fips.SHA2_384 self.now.state m →
                     out.new ≡ fips.sha384 m }
Sha384::reset    ensures { specs.Absorbed fips.SHA2_384 self.new.state [] }
```

and the same for `Sha512` with `SHA2_512` and `fips.sha512`. So a state that `new` or `reset`
made, and that `update` then fed d1, …, dk, each returning true, has absorbed d1 ‖ … ‖ dk, and
`digest` writes its hash. That conclusion follows from the contracts' shape, whatever
`specs.Absorbed` (`sha2/specs/Code.antt`) means; its definition matters for `fits`, since it
says that `total_len` is the length of the message absorbed.

## The claims table

| Claim | Status | Where |
|---|---|---|
| `sha384` and `sha512` compute the twin's SHA-384 and SHA-512 of their input, for every input: the twin's `hash`, which pads the message (§5.1.2), processes its blocks with `update_multi`, and takes the first 6 or 8 words of the state as bytes | **Proved** | `sha2/src/lib.rt`, `sha2/src/hacl.rt`, `sha2/proofs/Hash.antt` |
| `sha256` computes the twin's SHA-256 of its input, for every input of at most 2^61 − 1 bytes: the 32-bit twin's `hash` (`fips180/specs/Sha256.antt`), which pads the message (§5.1.1, with a 64-bit length), processes its 64-byte blocks with `update_multi`, and takes all eight words of the state as bytes | **Proved** | `sha2/src/lib.rt`, `sha2/src/hacl256.rt`, `sha2/proofs/Hash256.antt` |
| SHA-256's compression function: `sha256_update` computes the twin's `update` on one block. Its round (`shuffle_core`) is the twin's `shuffle_core_pre`, with libcrux's 32-bit rotations shown equal to the twin's `rotate_right`; its window of 16 words, updated in place by `ws_next`, holds words 16i to 16i + 15 of the twin's 64-word schedule before group i of rounds; the code's 64 constants K_t and its H^(0) are the twin's, by computation in the proofs | **Proved** | `sha2/src/hacl256.rt`, `sha2/proofs/Round256.antt`, `Schedule256.antt`, `Window256.antt`, `Block256.antt` |
| SHA-256's padding and blocks: `sha256_update_nblocks` is the twin's `update_multi` over whole blocks; `sha256_update_last` is `update_multi` over the last bytes followed by the twin's `pad`, in one block or two, from libcrux's 128-byte buffer, the length in bits written as 8 bytes, exactly for every length up to 2^61 − 1 bytes; the finish is the twin's `finish_md` | **Proved** | `sha2/proofs/Last256.antt`, `Padding256.antt`, `fips180/lemmas/Multi256.antt` |
| SHA-256's twin schedule `ws_pre`, built as F* builds it, is FIPS 180-4's: word t is M_t for t below 16, and σ1(W_{t−2}) + W_{t−7} + σ0(W_{t−15}) + W_{t−16} for t from 16 to 63 | **Proved** | `fips180/lemmas/Schedule256.antt` |
| The SHA-256 twin gives the published answers on 9 vectors: SHAVS SHA256ShortMsg at 0, 1, 55, 56, 63 and 64 bytes, SHA256LongMsg's first record (163 bytes), and FIPS 180-4's examples "abc" and the 56-byte two-block message | **Proved**, by `refl`, in `bazel build //fips180` | `fips180/lemmas/Kats256.antt` |
| The SHA-256 twin says what FIPS 180-4 and HACL*'s F* `Spec.SHA2` (for SHA2_256) say | **Reviewed** line by line (20 December 2026, Claude Opus 5.5), and again in an independent conformance review (GPT-6.3 Astra, read-only), which checked the 64 constants against HACL*'s F* source and libcrux | [docs/SPEC-REVIEW.md](SPEC-REVIEW.md), "SHA-256" |
| `hmac_sha384` and `hmac_sha512` compute the twin's HMAC, for every key and message: the key block is the twin's `wrap` (the key, or its hash if it is longer than 128 bytes, padded with zeros), the two pads its `xor` with 0x36 and 0x5c, and the inner and outer hashes its `hash` | **Proved** | `sha2/src/hmac.rt`, `sha2/proofs/Hmac.antt`, `HmacSteps.antt`, `Pads.antt` |
| The streaming types: `new` and `reset` give a state that has absorbed the empty message; `update` succeeds exactly when the total stays below 2^64 bytes, changes nothing when it fails, and when it succeeds gives a state that has absorbed the old message followed by the new piece, in each of HACL*'s three cases (the piece fits the buffer; the state is empty; the piece fills the buffer and more); `digest` gives the twin's hash of the message absorbed | **Proved** | `sha2/src/hacl.rt`, `sha2/proofs/Stream.antt`, `Streaming.antt` |
| The compression function: `sha512_update` computes the twin's `update` on one block. Its round (`shuffle_core`) is the twin's `shuffle_core_pre`, with libcrux's rotations shown equal to the twin's `rotate_right`; its 16-word window, updated in place by `ws_next` (HACL*'s), holds words 16i to 16i + 15 of the twin's message schedule before group i of rounds; the code's 80 constants K_t are the twin's, and its initial values H^(0) are the twin's, by computation in the proofs | **Proved** | `sha2/src/hacl.rt`, `sha2/proofs/Round.antt`, `Schedule.antt`, `Window.antt`, `Block.antt` |
| The twin's schedule `ws_pre`, built as F* builds it, is FIPS 180-4's: word t is M_t for t below 16, and σ1(W_{t−2}) + W_{t−7} + σ0(W_{t−15}) + W_{t−16} for t from 16 to 79 | **Proved** | `fips180/lemmas/Schedule.antt` |
| The padding and the blocks: `sha512_update_nblocks` is the twin's `update_multi` over whole blocks; `sha512_update_last` is `update_multi` over the last bytes followed by the twin's `pad`, in one block or two, from libcrux's 256-byte buffer; the finishes are the twin's `finish_md`; and `update_multi` distributes over a concatenation that starts with whole blocks | **Proved** | `sha2/proofs/Last.antt`, `Padding.antt`, `fips180/lemmas/Multi.antt` |
| All of `sha2` is `#[total]`: no panic, every index in bounds, no arithmetic overflow, every loop terminates. Every precondition of the port is a `requires`, proved at every call; of the public functions, only `sha256` has one (its input's length) | **Proved** | `sha2/src/`, `sha2/proofs/` |
| The twin gives the published answers on 24 vectors: SHA-384 and SHA-512 of six NIST SHAVS messages each (0, 1, 111, 112, 128 and 227 bytes), and HMAC-SHA-384 and HMAC-SHA-512 of RFC 4231's test cases 1, 2, 3, 4, 6 and 7 | **Proved**, by `refl`: AnTT's kernel runs the twin, in `bazel build //fips180` | `fips180/lemmas/Kats.antt` |
| The twin says what FIPS 180-4, RFC 2104 and FIPS 198-1 say, and what HACL*'s F* specifications say | **Reviewed** line by line | [docs/SPEC-REVIEW.md](SPEC-REVIEW.md) |
| The test driver, linked with `sha2`, is a whole program whose MIR has no undefined behavior for any input, and whose executable refines that MIR, up to the aborts for lack of a resource that the backend theorem allows | **Proved**: the driver's verdict | `cli/` |
| The driver parses requests, prints answers in hex, exits 2 at a malformed request and 1 at input that is not UTF-8, and runs the Monte Carlo tests | **Tested only** | `tests/` |

Every status in the table is Proved, Reviewed or Tested only.

## What is not claimed

- **SHA-256 messages of more than 2^61 − 1 bytes are not accepted.** `sha256`'s precondition
  excludes them, as FIPS 180-4 does; a caller must prove the bound. The driver checks it and
  calls a longer message malformed. (`sha2/src/lib.rt`)
- **Streaming SHA-256, HMAC-SHA-256 and SHA-224 are not ported**, so nothing is claimed of
  them. ([docs/PORTING.md](PORTING.md))
- **Constant time is not claimed**, for SHA-256 as for the rest. In the source, no branch,
  index, division or shift amount depends on a message's or a key's bytes: branches test
  lengths (the message's, the key's, the streaming state's total) and loop counters, indices
  are those and constants, and every shift is by a constant. Rattle makes no claim about
  timing, and nothing here checks the machine code. ([docs/PORTING.md](PORTING.md))
- **Secrets are not wiped.** libcrux zeroizes its temporaries; the port does not, since
  nothing in Rattle keeps a store of zeros to a dead local from being optimized away.
  Temporaries are left on the stack, including SHA-256's `last` and `hash_old` and HMAC's key
  block and pads. ([docs/PORTING.md](PORTING.md))

## What to trust

To believe the proved claims, read:

- the contracts in `sha2/src/lib.rt`. They name the twin, and, for the streaming types,
  `specs.Absorbed`, which need not be trusted for what `digest` gives after a run of
  `update`s (see [The contracts](#the-contracts));
- the twin, `fips180/specs/Sha2.antt`, `fips180/specs/Sha256.antt` and `fips180/specs/Hmac.antt`, against FIPS 180-4, RFC
  2104 and FIPS 198-1 ([docs/SPEC-REVIEW.md](SPEC-REVIEW.md) is our reading of them, and of
  HACL*'s F* text).

Nothing else in `specs/`, `lemmas/` or `proofs/` needs reading, since AnTT checks it. Rattle's
AnTT runs with the built-in `nat` extension, which computes on natural numbers natively. That
is part of what you trust, especially for the KATs, which run the twin, and for the steps of the
proofs that compute, such as the check that the code's constants are the twin's. Beyond that,
the claims rest on Rattle's
[trusted base](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md),
which includes its front end, AnTT, and a model of x86 and Linux. Rattle makes no claims about
timing, so nothing here says that the code runs in constant time, and nothing wipes secrets.
