# Building, testing and layout

- [Building and testing](#building-and-testing)
- [Build times](#build-times)
- [Local settings and the optional wrapper](#local-settings-and-the-optional-wrapper)
- [Regenerating the known answers](#regenerating-the-known-answers)
- [Layout](#layout)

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

`bazel build //...` exits 0 and ends with Bazel's `Build completed successfully`. Each test
exits 0 and ends with a summary line, such as `CAVP: 1835 of 1835 requests agree` (the
[README](../README.md#quick-start) lists them all); a disagreement is printed as a `FAIL` line,
and the exit status is then not 0. What each test covers, and its counts, are in
[TESTING.md](TESTING.md#the-tests).

## Build times

**With SHA-256, four jobs (21 December 2026, at `bd1ff57`, whose code is that of `917a2f2`).** From
a new output base, with `--jobs=4` on six cores of a machine shared with other work, and with
Rattle's standard library (`core`, `std`) taken from a Bazel disk cache rather than proved
again, `bazel build //...` took 45 s. Bazel's profile (`--profile`) gives the checks of the
crates here, all run in this build: 32.3 s for `sha2`'s theorem, 0.6 s for its contracts and
0.9 s for its typing; 1.7 s for `fips180`, its KATs included (0.5 s for its theorem, which runs
the KATs, 0.7 s for its contracts and 0.5 s for its typing); and 8.8 s for the driver (2.3 s
for its theorem, 6.5 s for its verdict). A build that also proves the standard library was not
measured again: it needs about 11 GB of memory for `core` and `std` and is shared across
repositories by the disk cache.

**Before SHA-256 was added (historical, eight jobs).** From a clean output tree, `bazel build
//...` took from 3 min 29 s to 4 min 41 s over three runs, with eight Bazel jobs on a
development machine shared with other work, nearly all of it checking the proofs of Rattle's
standard library. The checks of the crates here took about 70 s of that: 46 s for `sha2`'s
theorem and 6 s for its contracts and typing, 6 s for `fips180`, its KATs included (2.4 s for
its theorem, which runs the KATs, and 3.6 s for its contracts and typing), and 10 s for the
driver's theorem and verdict.

**The driver.** `bazel-bin/cli/sha2cli` built at `bd1ff57` has SHA-256
`80a9a930af1a0bb8a9914d8de465de91c467f46708c95fedd0e8b84b327bc831`; the code has not changed
since `917a2f2`, the commit that rattle-jose and rattle-cat pin (only comments in `MODULE.bazel`
and `sha2/BUILD.bazel` differ). On that driver every test passed: CAVP 1,835 of 1,835, ACVP
4,777 of 4,777 (the eight LDT tests skipped without `--ldt`), Wycheproof 348 of 348, RFC 4231
14 of 14, differential 8,000 of 8,000 for seeds 1 and 2, and the protocol test with 0 failures.

## Local settings and the optional wrapper

Settings for one machine, such as `--jobs`, go in an untracked `user.bazelrc`.

`tools/b` is an optional helper: it checks that `../rattle/rattle/build/rattle` has the SHA-256
above, then runs `bazel` with its arguments, and, if the environment variable `RATTLE_CPUS` is
set to a `taskset` CPU list and a sibling checkout of
[rattle-http](https://github.com/mikekelly/rattle-http) is present, runs it through that
repository's `tools/slice-lock`, confined to those CPUs. The planted-bug scripts call it.

## Regenerating the known answers

To regenerate `fips180/lemmas/Kats.antt`, run `python3 -I tools/antt_kats.py`. A build checks
it like any other file.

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
| `tests/` | The tests ([TESTING.md](TESTING.md)), and the planted bugs as exact patches (`mutations.py`, `replant.py`) |
| `testdata/` | NIST's CAVP and ACVP vectors and Wycheproof's, pinned ([SOURCES.md](../SOURCES.md)) |
| `third_party/` | The sources: libcrux's Rust, HACL*'s F* specifications, and the licences |
| `tools/` | The reader of NIST's .rsp files, the generator of `fips180/lemmas/Kats.antt` and `Kats256.antt`, and `b`, an optional build wrapper (above) |
| `docs/` | The claims (`CLAIMS.md`), the tests and planted bugs (`TESTING.md`), this page, the review of the twin (`SPEC-REVIEW.md`), the changes from libcrux's Rust (`PORTING.md`), and SHA-256's proof and planted bugs (`PROOFS.md`) |
