# Tests and planted bugs

What the tests of rattle-sha2 run, what no test reaches, and the bugs planted to check that the
proofs and the tests are not vacuous. The claims that the proofs establish are in
[CLAIMS.md](CLAIMS.md); how to build and run the tests is in [REPRODUCING.md](REPRODUCING.md).

- [The tests](#the-tests)
- [What no test reaches](#what-no-test-reaches)
- [Planted bugs](#planted-bugs)

## The tests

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
  2^32 bytes: all agree, in 70 to 85 s on one core of the development machine.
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

## What no test reaches

The tests that compare a truncated MAC first check that the driver's answer is a whole MAC, 96
or 128 lowercase hex digits. What no test reaches: the streaming state's limit of 2^64 − 1
bytes, where `update` returns false (its contract says when, and the driver cannot get there
in any reasonable time); a single slice of more than 4 GiB (the large-data tests pass 8 GiB in
pieces of 1 MiB); SHA-256 of a message whose length in bits needs the top byte of its 64-bit
field, 2^53 bytes or more (planted bug M9b of [docs/PROOFS.md](PROOFS.md) shows that only
the proof sees there); and HMAC keys at or beyond 2^32 − 128 bytes, outside the key sizes of HACL*'s
specification, where the twin's `hmac` is RFC 2104's formula still. The proofs cover all of
these.

## Planted bugs

### SHA-384, SHA-512 and HMAC

These seven bugs were first planted by hand, each in the code alone; they are now exact patches
in `tests/mutations.py` (labels K79 to SCHED), applied only to a disposable copy.
`tests/replant.py` re-measured them on 21 December 2026 in a disposable worktree at `bd1ff57`
(the code of `917a2f2`), with each Bazel command through the CPU lock: each fails
`tools/b build //fips180 //sha2`, and, built there without proofs (`proved = False` on
`//cli:sha2cli`, in the copy only), each also fails some of the tests. The raw results, one
JSON line per bug with SHA-256's below, are in [plants-remeasured.jsonl](plants-remeasured.jsonl).
To rerun:

```sh
git worktree add --detach ../rattle-sha2-plant && cp user.bazelrc ../rattle-sha2-plant/
python3 -I tests/replant.py ../rattle-sha2-plant results.jsonl K79 SIGMA1 PAD STREAM HMACKEY H7 SCHED
```

The counts are of requests that agree (CAVP of 1,835, ACVP of 4,777, Wycheproof's tests that
pass of 348, RFC 4231 of 14, differential of 8,000 per seed); SHA-256's requests are
unaffected by these bugs and still agree.

| Bug | Refused by the proofs in | Tests on the driver built without proofs |
|---|---|---|
| K79: the constant K_79 changed in its last digit | `hacl-sha512_update-loop-i0-preserved` (`Block.antt:53`: the code's K is no longer the twin's) | every SHA-384, SHA-512 and HMAC request fails: CAVP 130, ACVP 513, Wycheproof 216 (its invalid tests still pass, since a wrong MAC differs from their modified tags), RFC 4231 0, differential 4,000 and 4,000, protocol 128 failures |
| SIGMA1: Σ1's ROTR^14 made ROTR^15 (`e0 << 49 \| e0 >> 15`) | `hacl-shuffle_core-returns` (`Round.antt:24`) | as K79 |
| PAD: a padding length, one block when len + 16 ≤ 128, so that a message whose last block holds 112 bytes has its 0x80 overwritten by the length | `hacl-sha512_update_last-returns` (`Last.antt:85`: `omega` finds len = 112 with one block) | CAVP 1,827, ACVP 4,749, Wycheproof 344, differential 7,680 and 7,693; RFC 4231 and protocol pass |
| STREAM: `update` tests `chunk_len < 128 - sz` for a piece that fits the buffer, so a piece that exactly fills a partly full buffer goes to the third case, which processes the buffer at once, and `digest` processes it again | `hacl-update_384_512-returns-clause-absorbs` (`Stream.antt:209`: `omega` finds a piece of 128 bytes) | CAVP 1,833, ACVP 4,756, differential 7,846 and 7,817; Wycheproof, RFC 4231 and protocol pass, as they do not stream or stream only a few bytes |
| HMACKEY: HMAC-SHA-384's key padding `key_len < 128`, so that a key of exactly 128 bytes is hashed | `hmac-compute_sha2_384-returns` (`Hmac.antt:57`: the branch its answer names is gone) | CAVP 1,775, ACVP 4,702, differential 7,957 and 7,973; Wycheproof, RFC 4231 and protocol pass: none of their HMAC-SHA-384 keys is 128 bytes |
| H7: SHA-512's H_7^(0) changed in its last digit | `hacl-sha512_init`, goal `returns` left open | every SHA-512 and HMAC-SHA-512 request: CAVP 945, ACVP 1,753, Wycheproof 282, RFC 4231 7, differential 5,982 and 6,014, protocol 2 failures |
| SCHED: the message schedule reading W_{t−6} for W_{t−7} | `hacl-ws_next-loop-i0-preserved` (`Schedule.antt:22`: 9 expected, 10 found) | as K79 |

The first, by-hand measurement found the same: every bug refused by the proofs, and the same
tests failing.

### SHA-256

SHA-256's planted bugs are in `tests/mutations.py` (M6 to M12), as exact patches applied only to
a disposable copy (`tests/replant.py` re-measures them all), and recorded with what caught each
in [docs/PROOFS.md](PROOFS.md); the re-measurement of 21 December 2026 at `bd1ff57` gave the same
results as the one recorded there: seven in the code, each refused by the proofs;
six of them also failed the tests (a changed K_63 or H_7^(0), Σ1's ROTR^6 made ROTR^7, the
schedule's W_{t−7} read as W_{t−6} and the length in bytes failed every SHA-256 request but,
for the last, the empty message; a one-block padding at 56 bytes failed 2 CAVP, 4 ACVP and
722 differential requests), and one, the length written as 7 bytes, only the proof refuses,
since it changes only messages of 2^53 bytes or more. A changed K_63 in the twin failed all
nine of its KATs.

### The driver and the twin

Without the driver's check that hex has an even length, its build fails: the invariant of
`unhex`'s loop, which keeps `text[i + 1]` in bounds, no longer holds. Four planted bugs in the twin each failed its KATs
([docs/SPEC-REVIEW.md](SPEC-REVIEW.md)).
