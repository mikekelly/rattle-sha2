# rattle-sha2

SHA-256 (one-shot), SHA-384 and SHA-512 (FIPS 180-4), and HMAC-SHA-384 and HMAC-SHA-512
(RFC 2104, FIPS 198-1), in [Rattle](https://github.com/anthropics/rattle), ported from HACL*'s verified SHA-2 and HMAC
as Cryspen's libcrux ships them (Rust that KaRaMeL generated from HACL*'s F*), and proved in
AnTT, Rattle's proof assistant, to compute HACL*'s F* specification of them, which is
transliterated here as a twin in AnTT. Rattle is a Rust dialect whose programs carry
machine-checked proofs, which AnTT checks.

**Status.** Research code. It has not been audited, constant time is not claimed, and secrets
are not wiped. Read [the claims](docs/CLAIMS.md) before relying on it.

## At a glance

- **Proved**, for every input: `sha384`, `sha512`, `hmac_sha384` and `hmac_sha512` compute the
  twin's SHA-384, SHA-512 and HMAC; `sha256` computes the twin's SHA-256 for every input of at
  most 2^61 − 1 bytes (FIPS 180-4's bound, its one precondition); and the streaming types
  `Sha384` and `Sha512` give the twin's hash of the message absorbed.
- **Proved**: the twin's message schedules, built as F* builds them, are FIPS 180-4's
  recurrence; and the twin gives the published answers on 24 vectors for SHA-384, SHA-512 and
  HMAC and on 9 for SHA-256, by `refl`: AnTT's kernel runs the twin.
- **Proved**: all of `sha2` is `#[total]` (no panic, every index in bounds, no arithmetic
  overflow, every loop terminates), with no axioms; and the test driver, linked with `sha2`, is
  a whole program whose MIR has no undefined behavior for any input and whose executable
  refines that MIR, up to the aborts for lack of a resource that Rattle's backend theorem
  allows.
- **Reviewed** line by line, not proved: that the twin says what FIPS 180-4, RFC 2104, FIPS
  198-1 and HACL*'s F* specifications say ([docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md)). The
  proved claims are relative to the twin.
- **Tested only**: the driver's own parsing and printing. The executable that the tests run is
  the proved one; it agrees with NIST's CAVP and ACVP vectors, Wycheproof, RFC 4231, and
  Python's `hashlib` and `hmac` (OpenSSL) on random requests
  ([docs/TESTING.md](docs/TESTING.md)).
- Not here: streaming SHA-256, HMAC-SHA-256 and SHA-224 are not ported
  ([What is not claimed](docs/CLAIMS.md#what-is-not-claimed)).

The full table, with each claim's status and files, is in [docs/CLAIMS.md](docs/CLAIMS.md).
The claims rest on Rattle's [trusted base](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md);
[What to trust](docs/CLAIMS.md#what-to-trust) says what a reader must check.

## Quick start

Rattle publishes no binaries, so build its compiler from source first. Clone
[anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as
`../rattle`, check out commit `3237c1496`, and build it as its
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md) says (an x86-64 Linux host with AVX2, rustup, GCC and GNU tools; it
takes hours). The build is reproducible: `../rattle/rattle/build/rattle` should have SHA-256
`f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.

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

A successful build ends with `Build completed successfully` and exit status 0. Each test exits
0 and ends with a summary line:

```
CAVP: 1835 of 1835 requests agree
ACVP: 4777 of 4777 requests agree
Wycheproof: 348 of 348 tests pass (HMAC-SHA-384 invalid 108, HMAC-SHA-384 valid 66, HMAC-SHA-512 invalid 108, HMAC-SHA-512 valid 66)
RFC 4231: 14 of 14 requests agree
differential: 8000 of 8000 requests agree
differential: 8000 of 8000 requests agree
120 malformed requests each stopped the driver with exit status 2; 5 lines that are not UTF-8 each stopped it with exit status 1; 5 groups of well-formed edge cases; 0 failures
```

`tests/acvp.py` also says what it skips: 892 AFT tests whose messages are not whole bytes, the
4 SHA2-256 LDT tests (streaming SHA-256 is not ported), and, without `--ldt`, the 8 LDT tests
of 1 to 8 GiB.

The exact steps for the compiler, build times, local settings and the repository's layout are
in [docs/REPRODUCING.md](docs/REPRODUCING.md).

## Using it

The library is the Bazel target `//sha2` (`@rattle_sha2//sha2` from another module); the twin
that its contracts cite is `//fips180`. Its whole interface:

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

The test driver reads one request a line and prints the answer in hex (its protocol is at the
top of `cli/src/main.rt`):

```sh
$ printf 'sha 256 616263\n' | bazel-bin/cli/sha2cli
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

## Documentation

| Document | Contents |
|---|---|
| [docs/CLAIMS.md](docs/CLAIMS.md) | [How the claims count](docs/CLAIMS.md#how-the-claims-count), [the contracts](docs/CLAIMS.md#the-contracts), [the full claims table](docs/CLAIMS.md#the-claims-table), [what is not claimed](docs/CLAIMS.md#what-is-not-claimed) and [what to trust](docs/CLAIMS.md#what-to-trust) |
| [docs/TESTING.md](docs/TESTING.md) | [The tests](docs/TESTING.md#the-tests) and their counts, [what no test reaches](docs/TESTING.md#what-no-test-reaches), and the [planted bugs](docs/TESTING.md#planted-bugs) |
| [docs/PROOFS.md](docs/PROOFS.md) | SHA-256: the steps of its proof, and its planted bugs with what caught each |
| [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) | The review of the twin against FIPS 180-4, RFC 2104, FIPS 198-1 and HACL*'s F* text |
| [docs/PORTING.md](docs/PORTING.md) | Every change from libcrux's Rust, and why |
| [docs/REPRODUCING.md](docs/REPRODUCING.md) | [Building and testing](docs/REPRODUCING.md#building-and-testing), [build times](docs/REPRODUCING.md#build-times), the optional `tools/b` wrapper, and the [layout](docs/REPRODUCING.md#layout) |
| [SOURCES.md](SOURCES.md), [NOTICE](NOTICE) | Where the ported code, the specifications and the test vectors came from, with commits and hashes |

## Related projects

- [rattle-crypto](https://github.com/mikekelly/rattle-crypto): the index of the verified
  cryptography repositories in Rattle.
- Repositories that build on this one:
  [rattle-p384](https://github.com/mikekelly/rattle-p384) (ECDSA over P-384 with SHA-384, and
  RFC 6979's nonces by HMAC-SHA-384) and
  [rattle-composite-mldsa](https://github.com/mikekelly/rattle-composite-mldsa) (composite
  ML-DSA signatures, whose pre-hash is SHA-512).
- [rattle-pki](https://github.com/mikekelly/rattle-pki),
  [rattle-jose](https://github.com/mikekelly/rattle-jose),
  [rattle-tls](https://github.com/mikekelly/rattle-tls) and
  [rattle-cat](https://github.com/mikekelly/rattle-cat) also depend on it; their hub is
  [rattle-http](https://github.com/mikekelly/rattle-http).
- [rattle-sha3](https://github.com/mikekelly/rattle-sha3): SHA-3 and SHAKE, the sibling hash
  library.

## License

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
