# rattle-sha2

SHA-256 (one-shot), SHA-384 and SHA-512 (FIPS 180-4), and HMAC-SHA-384 and HMAC-SHA-512
(RFC 2104, FIPS 198-1), in [Rattle](https://github.com/anthropics/rattle), ported from HACL*'s verified SHA-2 and HMAC
as Cryspen's libcrux ships them (Rust that KaRaMeL generated from HACL*'s F*), and proved in
AnTT, Rattle's proof assistant, to compute HACL*'s F* specification of them, which is
transliterated here as a twin in AnTT.

```rust
pub fn sha256(data: &[u8], out: &mut [u8; 32])      // data: at most 2^61 - 1 bytes
pub fn sha384(data: &[u8], out: &mut [u8; 48])
pub fn sha512(data: &[u8], out: &mut [u8; 64])
pub fn hmac_sha384(key: &[u8], data: &[u8], out: &mut [u8; 48])
pub fn hmac_sha512(key: &[u8], data: &[u8], out: &mut [u8; 64])

impl Sha384 {                               // and Sha512, whose digest is 64 bytes
    pub fn new() -> Sha384
    pub fn update(&mut self, data: &[u8]) -> bool
    pub fn digest(&self, out: &mut [u8; 48])
    pub fn reset(&mut self)
}
```

`sha384` and `sha512` hash any byte slice: messages are whole bytes, so FIPS 180-4's messages
of other bit lengths cannot be passed. `sha256` hashes a byte slice of at most 2^61 − 1 bytes,
FIPS 180-4's bound for SHA-256 (fewer than 2^64 bits, the length that its padding writes in 64
bits); that bound is its one precondition, which every caller must prove. Only the one-shot
SHA-256 is here: there is no streaming SHA-256 type, no HMAC-SHA-256 and no SHA-224. `hmac_sha384` and `hmac_sha512` take a key and a message
that are any byte slices: a key longer than a block (128 bytes) is hashed first, as RFC 2104
says. `Sha384`
and `Sha512` hash a message fed a piece at a time: `update` absorbs a piece, and returns false,
changing nothing, only if the message would pass 2^64 − 1 bytes; `digest` writes the hash of
what was absorbed and leaves the state as it was, so more can follow; `reset` starts again.
None but `sha256` has a precondition. These are the library's whole interface: the modules that implement
them, whose functions have preconditions on lengths, are private.

These are deterministic primitives. They serve particular combinations of algorithms: for
example ECDSA over P-384 with SHA-384, where RFC 6979's deterministic nonces use HMAC with the
message hash chosen, here HMAC-SHA-384 (RFC 6979 also gives P-384 examples with other hashes);
or a composite ML-DSA signature whose pre-hash is SHA-512 (others use other hashes: the
ML-DSA-87 and Ed448 composite uses SHAKE256). This library implements only the hashes and HMAC,
and claims nothing about those schemes.

## What is proved, and what is only tested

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

| Claim | Status | Where |
|---|---|---|
| `sha384` and `sha512` compute the twin's SHA-384 and SHA-512 of their input, for every input: the twin's `hash`, which pads the message (§5.1.2), processes its blocks with `update_multi`, and takes the first 6 or 8 words of the state as bytes | **Proved** | `sha2/src/lib.rt`, `sha2/src/hacl.rt`, `sha2/proofs/Hash.antt` |
| `sha256` computes the twin's SHA-256 of its input, for every input of at most 2^61 − 1 bytes: the 32-bit twin's `hash` (`fips180/specs/Sha256.antt`), which pads the message (§5.1.1, with a 64-bit length), processes its 64-byte blocks with `update_multi`, and takes all eight words of the state as bytes | **Proved** | `sha2/src/lib.rt`, `sha2/src/hacl256.rt`, `sha2/proofs/Hash256.antt` |
| SHA-256's compression function: `sha256_update` computes the twin's `update` on one block. Its round (`shuffle_core`) is the twin's `shuffle_core_pre`, with libcrux's 32-bit rotations shown equal to the twin's `rotate_right`; its window of 16 words, updated in place by `ws_next`, holds words 16i to 16i + 15 of the twin's 64-word schedule before group i of rounds; the code's 64 constants K_t and its H^(0) are the twin's, by computation in the proofs | **Proved** | `sha2/src/hacl256.rt`, `sha2/proofs/Round256.antt`, `Schedule256.antt`, `Window256.antt`, `Block256.antt` |
| SHA-256's padding and blocks: `sha256_update_nblocks` is the twin's `update_multi` over whole blocks; `sha256_update_last` is `update_multi` over the last bytes followed by the twin's `pad`, in one block or two, from libcrux's 128-byte buffer, the length in bits written as 8 bytes, exactly for every length up to 2^61 − 1 bytes; the finish is the twin's `finish_md` | **Proved** | `sha2/proofs/Last256.antt`, `Padding256.antt`, `fips180/lemmas/Multi256.antt` |
| SHA-256's twin schedule `ws_pre`, built as F* builds it, is FIPS 180-4's: word t is M_t for t below 16, and σ1(W_{t−2}) + W_{t−7} + σ0(W_{t−15}) + W_{t−16} for t from 16 to 63 | **Proved** | `fips180/lemmas/Schedule256.antt` |
| The SHA-256 twin gives the published answers on 9 vectors: SHAVS SHA256ShortMsg at 0, 1, 55, 56, 63 and 64 bytes, SHA256LongMsg's first record (163 bytes), and FIPS 180-4's examples "abc" and the 56-byte two-block message | **Proved**, by `refl`, in `bazel build //fips180` | `fips180/lemmas/Kats256.antt` |
| The SHA-256 twin says what FIPS 180-4 and HACL*'s F* `Spec.SHA2` (for SHA2_256) say | **Reviewed** line by line (20 December 2026, Claude Opus 5.5), and again in an independent conformance review (GPT-6.3 Astra, read-only), which checked the 64 constants against HACL*'s F* source and libcrux | [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md), "SHA-256" |
| `hmac_sha384` and `hmac_sha512` compute the twin's HMAC, for every key and message: the key block is the twin's `wrap` (the key, or its hash if it is longer than 128 bytes, padded with zeros), the two pads its `xor` with 0x36 and 0x5c, and the inner and outer hashes its `hash` | **Proved** | `sha2/src/hmac.rt`, `sha2/proofs/Hmac.antt`, `HmacSteps.antt`, `Pads.antt` |
| The streaming types: `new` and `reset` give a state that has absorbed the empty message; `update` succeeds exactly when the total stays below 2^64 bytes, changes nothing when it fails, and when it succeeds gives a state that has absorbed the old message followed by the new piece, in each of HACL*'s three cases (the piece fits the buffer; the state is empty; the piece fills the buffer and more); `digest` gives the twin's hash of the message absorbed | **Proved** | `sha2/src/hacl.rt`, `sha2/proofs/Stream.antt`, `Streaming.antt` |
| The compression function: `sha512_update` computes the twin's `update` on one block. Its round (`shuffle_core`) is the twin's `shuffle_core_pre`, with libcrux's rotations shown equal to the twin's `rotate_right`; its 16-word window, updated in place by `ws_next` (HACL*'s), holds words 16i to 16i + 15 of the twin's message schedule before group i of rounds; the code's 80 constants K_t are the twin's, and its initial values H^(0) are the twin's, by computation in the proofs | **Proved** | `sha2/src/hacl.rt`, `sha2/proofs/Round.antt`, `Schedule.antt`, `Window.antt`, `Block.antt` |
| The twin's schedule `ws_pre`, built as F* builds it, is FIPS 180-4's: word t is M_t for t below 16, and σ1(W_{t−2}) + W_{t−7} + σ0(W_{t−15}) + W_{t−16} for t from 16 to 79 | **Proved** | `fips180/lemmas/Schedule.antt` |
| The padding and the blocks: `sha512_update_nblocks` is the twin's `update_multi` over whole blocks; `sha512_update_last` is `update_multi` over the last bytes followed by the twin's `pad`, in one block or two, from libcrux's 256-byte buffer; the finishes are the twin's `finish_md`; and `update_multi` distributes over a concatenation that starts with whole blocks | **Proved** | `sha2/proofs/Last.antt`, `Padding.antt`, `fips180/lemmas/Multi.antt` |
| All of `sha2` is `#[total]`: no panic, every index in bounds, no arithmetic overflow, every loop terminates. Every precondition of the port is a `requires`, proved at every call; of the public functions, only `sha256` has one (its input's length) | **Proved** | `sha2/src/`, `sha2/proofs/` |
| The twin gives the published answers on 24 vectors: SHA-384 and SHA-512 of six NIST SHAVS messages each (0, 1, 111, 112, 128 and 227 bytes), and HMAC-SHA-384 and HMAC-SHA-512 of RFC 4231's test cases 1, 2, 3, 4, 6 and 7 | **Proved**, by `refl`: AnTT's kernel runs the twin, in `bazel build //fips180` | `fips180/lemmas/Kats.antt` |
| The twin says what FIPS 180-4, RFC 2104 and FIPS 198-1 say, and what HACL*'s F* specifications say | **Reviewed** line by line | [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) |
| The test driver, linked with `sha2`, is a whole program whose MIR has no undefined behavior for any input, and whose executable refines that MIR, up to the aborts for lack of a resource that the backend theorem allows | **Proved**: the driver's verdict | `cli/` |
| The driver parses requests, prints answers in hex, exits 2 at a malformed request and 1 at input that is not UTF-8, and runs the Monte Carlo tests | **Tested only** | `tests/` |

Every status in the table is Proved, Reviewed or Tested only.

### What is not claimed

- **SHA-256 messages of more than 2^61 − 1 bytes are not accepted.** `sha256`'s precondition
  excludes them, as FIPS 180-4 does; a caller must prove the bound. The driver checks it and
  calls a longer message malformed. (`sha2/src/lib.rt`)
- **Streaming SHA-256, HMAC-SHA-256 and SHA-224 are not ported**, so nothing is claimed of
  them. ([docs/PORTING.md](docs/PORTING.md))
- **Constant time is not claimed**, for SHA-256 as for the rest. In the source, no branch,
  index, division or shift amount depends on a message's or a key's bytes: branches test
  lengths (the message's, the key's, the streaming state's total) and loop counters, indices
  are those and constants, and every shift is by a constant. Rattle makes no claim about
  timing, and nothing here checks the machine code. ([docs/PORTING.md](docs/PORTING.md))
- **Secrets are not wiped.** libcrux zeroizes its temporaries; the port does not, since
  nothing in Rattle keeps a store of zeros to a dead local from being optimized away.
  Temporaries are left on the stack, including SHA-256's `last` and `hash_old` and HMAC's key
  block and pads. ([docs/PORTING.md](docs/PORTING.md))

The tests are (each runs as `python3 -I tests/NAME.py bazel-bin/cli/sha2cli`):

- `tests/cavp.py`: NIST CAVP. SHAVS for SHA-384 and SHA-512: all 514 ShortMsg and LongMsg
  vectors (129 and 128 for each), each by the one-shot function and again by the streaming
  type with the message cut into 1 to 6 random pieces, some empty (1,028 requests); and both
  Monte Carlo tests, whose 100 checkpoints must each agree. HMAC (HMAC.rsp): all 300 vectors of
  [L=48] and 375 of [L=64], compared on the first Tlen bytes, as the file truncates its MACs;
  their keys run from 50 to 145 bytes, across the block length of 128. SHA-256, which is
  one-shot only: all 129 SHA256ShortMsg and SHA256LongMsg vectors (65 and 64) by `sha 256`, and
  its Monte Carlo test (100 checkpoints). 1,835 requests, all agree.
- `tests/acvp.py`: NIST ACVP. SHA2-512: all 1,024 AFT tests, by the one-shot function and the
  streaming type; SHA2-384: the 132 of its 1,024 AFT tests whose messages are whole bytes (the
  other 892 are messages of a number of bits that is not a multiple of 8, which this
  byte-oriented library cannot take; they are skipped, and counted). The MCT tests: SHA2-384's
  is the "standard" Monte Carlo test, SHAVS's; SHA2-512's is the "alternate" one, whose messages
  are cut or padded with zeros to the seed's length (379 bytes). HMAC-SHA2-384 and
  HMAC-SHA2-512: all 975 AFT tests of each, compared on the first macLen bits, with keys of 1
  to 256 bytes. SHA2-256 (fetched at the same ACVP-Server commit): all
  512 AFT tests, by the one-shot function, and its MCT test, the "alternate" one (by
  `monte-alt 256`); its four LDT tests are not run, since they need the streaming SHA-256,
  which is not ported (they are counted as skipped). 4,777 requests, all agree. With `--ldt`, also the eight LDT tests, messages of
  1, 2, 4 and 8 GiB, fed to the streaming type 1 MiB at a time, so that the total passes
  2^32 bytes: all agree, in 70 to 85 s on one core of this machine.
- `tests/wycheproof.py`: all 348 of Wycheproof's HMAC-SHA-384 and HMAC-SHA-512 tests (174 each:
  66 valid, and 108 invalid, with a modified tag), with full and truncated tags. A test passes
  when the MAC, truncated to the tag size, equals the tag exactly when the test is valid. All
  348 pass.
- `tests/rfc4231.py`: RFC 4231's test cases 1 to 7 (§4.2 to §4.8), for HMAC-SHA-384 and
  HMAC-SHA-512; test case 5 is compared on its 128-bit truncation, and test cases 6 and 7 have
  keys of 131 bytes. 14 requests, all agree.
- `tests/differential.py`: random requests against Python's `hashlib` and `hmac` (OpenSSL),
  with message lengths near the padding's boundaries (0, 111, 112 and 127 bytes past a block,
  and multiples of 128) and at random up to 1,000 bytes. Each request is a one-shot hash, a
  streamed hash with random pieces (some empty, some that fill the buffer exactly or cross
  several blocks), a streamed hash with a `digest` after each piece (each must be the hash of
  the message so far), a streamed hash on a state that was used and `reset`, or an HMAC with a
  key of 0 to 300 bytes, clustered at 47, 48, 63, 64, 127, 128, 129 and 130. 4,000 requests
  per seed; then 4,000 one-shot SHA-256 requests against `hashlib.sha256`, with lengths near
  SHA-256's padding boundaries (0, 1, 54 to 57, 62 and 63 bytes past a block of 64, and
  multiples of 64) and at random up to 1,000 bytes. Seeds 1 and 2 run, 8,000 requests each,
  and all agree.
- `tests/protocol.py`: the driver's protocol. 120 malformed requests, among them hex of odd
  length or with a digit that is not hex, a field missing or extra, an unknown command or
  algorithm, SHA-256 (`256`) with a command other than `sha`, `monte` and `monte-alt`, a seed
  for `monte` that is not a digest's length, and counts for `repeat` that are
  not decimal or are 10^9 and over, each stop the driver with exit status 2 after it has
  answered the request before; 5 lines that are not valid UTF-8 each stop it with exit status 1,
  likewise; empty lines, the hex digits A to F in upper and mixed case (checked against
  Python), a missing final newline, `-` and empty pieces for no bytes, a `repeat` count of 0,
  and SHA-256 of no bytes, of "abc" and of upper-case hex are accepted.

The tests that compare a truncated MAC first check that the driver's answer is a whole MAC, 96
or 128 lowercase hex digits. What no test reaches: the streaming state's limit of 2^64 − 1
bytes, where `update` returns false (its contract says when, and the driver cannot get there
in any reasonable time); a single slice of more than 4 GiB (the large-data tests pass 8 GiB in
pieces of 1 MiB); SHA-256 of a message whose length in bits needs the top byte of its 64-bit
field, 2^53 bytes or more (planted bug M9b of [docs/PROOFS.md](docs/PROOFS.md) shows that only
the proof sees there); and HMAC keys at or beyond 2^32 − 128 bytes, outside the key sizes of HACL*'s
specification, where the twin's `hmac` is RFC 2104's formula still. The proofs cover all of
these.

Planted bugs, by hand (the patches are not in this repository), each in the code alone. Each one
made `bazel build //sha2` fail. Built without proofs (by a temporary `proved = False` target of
the driver, not kept), each also failed some of the tests:

| Bug | Refused by the proofs in | Tests that failed |
|---|---|---|
| The constant K_79 changed in its last digit | `Block.antt` (the code's K is no longer the twin's) | all six: every hash and MAC is wrong (Wycheproof's invalid tests still pass, since a wrong MAC differs from their modified tags) |
| Σ1's ROTR^14 made ROTR^15 (`e0 << 49 \| e0 >> 15`) | `Round.antt` | all six, as for K_79 |
| A padding length: one block when len + 16 ≤ 128, so that a message whose last block holds 112 bytes has its 0x80 overwritten by the length | `Last.antt` | CAVP (8 requests), ACVP (28), Wycheproof (4), differential (320); RFC 4231 and protocol passed |
| A streaming off-by-one: `update` tests `chunk_len < 128 - sz` for a piece that fits the buffer, so a piece that exactly fills a partly full buffer goes to the third case, which processes the buffer at once, and `digest` processes it again | `Stream.antt` | CAVP (2), ACVP (21), differential (154); Wycheproof and RFC 4231 passed, as they do not stream, and so did the protocol test, which streams only a few bytes |
| HMAC's key padding: `key_len < 128` in HMAC-SHA-384, so that a key of exactly 128 bytes is hashed | `Hmac.antt` | CAVP (60), ACVP (75), differential (43); Wycheproof and RFC 4231 passed: none of their HMAC-SHA-384 keys is 128 bytes |
| SHA-512's H_7^(0) changed in its last digit | `sha512_init`'s goal, left open | every SHA-512 and HMAC-SHA-512 request, in all six |
| The message schedule reading W_{t−6} for W_{t−7} | `Schedule.antt` | all six, as for K_79 |

SHA-256's planted bugs are in `tests/mutations256.py`, as exact patches applied only to a
disposable copy (`tests/replant256.py` re-measures them all), and recorded with what caught each
in [docs/PROOFS.md](docs/PROOFS.md): seven in the code, each refused by the proofs;
six of them also failed the tests (a changed K_63 or H_7^(0), Σ1's ROTR^6 made ROTR^7, the
schedule's W_{t−7} read as W_{t−6} and the length in bytes failed every SHA-256 request but,
for the last, the empty message; a one-block padding at 56 bytes failed 2 CAVP, 4 ACVP and
722 differential requests), and one, the length written as 7 bytes, only the proof refuses,
since it changes only messages of 2^53 bytes or more. A changed K_63 in the twin failed all
nine of its KATs.

Without the driver's check that hex has an even length, its build fails: the invariant of
`unhex`'s loop, which keeps `text[i + 1]` in bounds, no longer holds. Four planted bugs in the twin each failed its KATs
([docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md)).

## Layout

| Path | Contents |
|---|---|
| `fips180/specs/Sha2.antt` | The twin, which the contracts cite: FIPS 180-4's SHA-384 and SHA-512 in AnTT, transliterated from HACL*'s F* specification |
| `fips180/specs/Sha256.antt` | The 32-bit twin, which `sha256`'s contract cites: FIPS 180-4's SHA-256, transliterated from the same F* for SHA2_256 |
| `fips180/specs/Hmac.antt` | HMAC over them, transliterated from HACL*'s `Spec.Agile.HMAC` |
| `fips180/lemmas/` | Facts about the twin that cite no goal: `Schedule.antt` (the schedule is FIPS's recurrence), `Multi.antt` (`update_multi` and the padding), `Bytes.antt`; and `Kats.antt`, the known answers (generated by `tools/antt_kats.py`); the same for SHA-256 in `Schedule256.antt`, `Multi256.antt`, `Bytes256.antt` and `Kats256.antt` |
| `sha2/src/` | The port: `hacl.rt` (SHA-384 and SHA-512, from libcrux's `hacl.rs`), `hacl256.rt` (the one-shot SHA-256, from the same file), `hmac.rt` (HMAC), `fstar.rt` and `lowstar.rt` (the helpers they call), all private; `lib.rt`, the public functions and types |
| `sha2/specs/Code.antt` | What the internal contracts name beyond the twin: HACL*'s `ws_next`, the window of the schedule, and `absorbed`, what a streaming state holds; `Code256.antt`, the same for SHA-256 |
| `sha2/proofs/` | The proofs: answers to goals in `Round.antt`, `Schedule.antt`, `Block.antt`, `Last.antt`, `Hash.antt`, `Hmac.antt` and `Stream.antt`, and for SHA-256 `Round256.antt`, `Schedule256.antt`, `Block256.antt`, `Last256.antt` and `Hash256.antt`; loop invariants in `Invariants.antt`; the other files are lemmas that cite no goal |
| `cli/` | The test driver: a proved whole program with `sha2`, whose executable, the one that the tests run, refines its MIR. Its line protocol is at the top of `cli/src/main.rt` |
| `tests/` | The tests above |
| `testdata/` | NIST's CAVP and ACVP vectors and Wycheproof's, pinned ([SOURCES.md](SOURCES.md)) |
| `third_party/` | The sources: libcrux's Rust, HACL*'s F* specifications, and the licences |
| `tools/` | The reader of NIST's .rsp files, and the generator of `fips180/lemmas/Kats.antt` and `Kats256.antt` |
| `docs/` | The review of the twin, the changes from libcrux's Rust, and SHA-256's planted bugs (`PROOFS.md`) |

## Building and testing

Rattle publishes no binaries, so build its compiler from source. Clone
[anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as
`../rattle`, check out commit `3237c1496`, and follow its
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md)
(an x86-64 Linux host with AVX2, rustup, GCC and GNU tools). In `../rattle/rattle`:

```sh
(cd ../antt && rustup target add x86_64-unknown-linux-musl)
./bootstrap.sh
```

It takes hours. Its build is reproducible, so `../rattle/rattle/build/rattle` should have
SHA-256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.

Then, with [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`:

```sh
bazel build //...      # exit 0: every proof checks, and the driver has its verdict
python3 -I tests/cavp.py bazel-bin/cli/sha2cli
python3 -I tests/acvp.py bazel-bin/cli/sha2cli                # add --ldt for the 1 to 8 GiB tests
python3 -I tests/wycheproof.py bazel-bin/cli/sha2cli
python3 -I tests/rfc4231.py bazel-bin/cli/sha2cli
python3 -I tests/differential.py bazel-bin/cli/sha2cli 4000 1  # count, seed
python3 -I tests/differential.py bazel-bin/cli/sha2cli 4000 2
python3 -I tests/protocol.py bazel-bin/cli/sha2cli
```

Before SHA-256 was added, from a clean output tree, `bazel build //...` took from 3 min 29 s to 4 min 41 s over three runs,
on 8 cores of this machine (shared with other work, under `nice`), nearly all of it checking
the proofs of Rattle's standard library. The checks of the crates here took about 70 s of
that: 46 s for `sha2`'s theorem and 6 s for its contracts and typing, 6 s for `fips180`, its
KATs included (2.4 s for its theorem, which runs the KATs, and 3.6 s for its contracts and
typing), and 10 s for the driver's theorem and verdict.
Settings for one machine, such as `--jobs`, go in an untracked `user.bazelrc`.

To regenerate `fips180/lemmas/Kats.antt`, run `python3 -I tools/antt_kats.py`. A build checks
it like any other file.

## What to trust

To believe the proved claims, read:

- the contracts in `sha2/src/lib.rt`. They name the twin, and, for the streaming types,
  `specs.Absorbed`, which need not be trusted for what `digest` gives after a run of
  `update`s (see above);
- the twin, `fips180/specs/Sha2.antt`, `fips180/specs/Sha256.antt` and `fips180/specs/Hmac.antt`, against FIPS 180-4, RFC
  2104 and FIPS 198-1 ([docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) is our reading of them, and of
  HACL*'s F* text).

Nothing else in `specs/`, `lemmas/` or `proofs/` needs reading, since AnTT checks it. Rattle's
AnTT runs with the built-in `nat` extension, which computes on natural numbers natively. That
is part of what you trust, especially for the KATs, which run the twin, and for the steps of the
proofs that compute, such as the check that the code's constants are the twin's. Beyond that,
the claims rest on Rattle's
[trusted base](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md),
which includes its front end, AnTT, and a model of x86 and Linux. Rattle makes no claims about
timing, so nothing here says that the code runs in constant time, and nothing wipes secrets.

## Licences

This repository is under the MIT License ([LICENSE](LICENSE)), except for material from other
projects, which keeps its own licence. [NOTICE](NOTICE) lists the sources.

- Files ported from libcrux, and through it from HACL*, keep their Apache License 2.0, and say
  so in their headers: `sha2/src/hacl.rt`, `sha2/src/hacl256.rt`, `sha2/src/hmac.rt`,
  `sha2/src/fstar.rt` and `sha2/src/lowstar.rt`. So do `fips180/specs/Sha2.antt`,
  `fips180/specs/Sha256.antt` and `fips180/specs/Hmac.antt`, which transliterate HACL*'s F*
  specifications, and `sha2/specs/Code.antt` and `Code256.antt`, which restate two
  definitions of HACL*'s `Hacl.Spec.SHA2`. The licence texts are in
  [third_party/libcrux/LICENSE](third_party/libcrux/LICENSE) and
  [third_party/hacl-star/LICENSE](third_party/hacl-star/LICENSE).
- `MODULE.bazel` and `.bazelrc` copy some of Rattle's settings, and those keep Rattle's
  Apache-2.0 licence ([third_party/rattle/LICENSE.txt](third_party/rattle/LICENSE.txt)), as
  their headers say.
- The Wycheproof vectors are under the Apache License 2.0
  ([testdata/wycheproof/LICENSE](testdata/wycheproof/LICENSE)); the CAVP and ACVP vectors come
  from NIST, the CAVP ones with NIST's distribution statement for such data
  ([third_party/nist/NOTICE.txt](third_party/nist/NOTICE.txt)) and the ACVP ones with their
  repository's notice ([third_party/acvp/NOTICE.txt](third_party/acvp/NOTICE.txt)). RFC 4231's
  vectors are typed into `tests/rfc4231.py` and `fips180/lemmas/Kats.antt` from the RFC, with
  their sections; they are quoted test data, not under this repository's MIT License.
