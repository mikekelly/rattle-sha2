# Sources

Fetched on 20 December 2026, pinned to these commits. SHA-256 of each file follows.

- `third_party/libcrux/`: Cryspen libcrux, https://github.com/cryspen/libcrux, commit ba253df469d8: `crates/algorithms/sha2/src/hacl.rs` (as `sha2-hacl.rs`) and `crates/algorithms/hmac/src/hacl/hmac.rs` (as `hmac-hacl.rs`), Rust generated from HACL*'s verified SHA-2 and HMAC, and `LICENSE`; and, fetched later the same day from the same commit, the helpers they call from `crates/utils/hacl-rs/src/`: `fstar/uint128.rs`, `lowstar/endianness.rs` (as `fstar-uint128.rs` and `lowstar-endianness.rs`, the same files as rattle-x25519's) and `streaming_types.rs`. Apache License 2.0.
- `third_party/hacl-star/`: HACL*, https://github.com/hacl-star/hacl-star, commit f557259007db, `specs/Spec.SHA2.fst(i)`, `Spec.SHA2.Constants.fst`, `Spec.Hash.Definitions.fst`, `Spec.Hash.MD.fst` and `Spec.Agile.HMAC.fst(i)`, the F* specifications that HACL*'s proofs target, and `LICENSE`. Apache License 2.0.
- `testdata/cavp/`: NIST CAVP, https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip and .../mac/hmactestvectors.zip (SHAVS byte-oriented vectors, and HMAC). From the National Institute of Standards and Technology; NIST's distribution statement for such data, from https://www.nist.gov/open/license, is quoted in `third_party/nist/NOTICE.txt`.
- `testdata/acvp/`: NIST ACVP-Server, https://github.com/usnistgov/ACVP-Server, commit c719d09ba78c, `gen-val/json-files/` SHA2-384-1.0, SHA2-512-1.0, HMAC-SHA2-384-1.0, HMAC-SHA2-512-1.0; and, fetched on the same day for the `sha256` branch from the same commit, SHA2-256-1.0. From the National Institute of Standards and Technology; its notice is in `third_party/acvp/NOTICE.txt`.
- `testdata/wycheproof/`: C2SP Wycheproof, https://github.com/C2SP/wycheproof, commit cb2308fa39a7, `testvectors_v1/hmac_sha384_test.json`, `hmac_sha512_test.json`, and its `LICENSE`. Apache License 2.0.
- RFC 4231, https://www.rfc-editor.org/rfc/rfc4231.txt: its test cases 1 to 7 (§4.2 to §4.8) are typed into `tests/rfc4231.py`, which cites each section, and from there into `fips180/lemmas/Kats.antt`. FIPS 180-4's SHA-256 examples ("abc" and the 56-byte two-block message, from NIST's "Examples with Intermediate Values", https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA256.pdf) are typed into `tools/antt_kats.py` and from there into `fips180/lemmas/Kats256.antt`; the document is not in this repository, and the hash below is of the PDF that was read. The RFC itself is not in this repository; the hash below is of the text that was read.
- Read and cited, not copied (docs/SPEC-REVIEW.md): from HACL* at commit f557259007db, `specs/Spec.Agile.Hash.fst(i)` (`init`, `update`, `update_multi`, `finish_md`, `hash'`), `lib/Lib.UpdateMulti.fst` (`mk_update_multi`), `lib/Lib.IntTypes.fst(i)` (`rotate_right`, `shift_left`, `shift_right`, `lognot`, `add_mod`), `lib/Lib.ByteSequence.fst(i)` (`nat_from_intseq_be_`, `nat_to_intseq_be_`, `uint_to_bytes_be`, `uint_from_bytes_be`, `uints_to_bytes_be`, `uints_from_bytes_be`), `lib/Lib.Sequence.fst(i)` (`sub`, `createi`), `lib/Lib.LoopCombinators.fst(i)` (`repeati`, `repeat_right`, `unfold_repeati`), and `code/sha2-mb/Hacl.Spec.SHA2.fst` (`ws_next_inner`, `ws_next`, which `sha2/specs/Code.antt` restates); from KaRaMeL, https://github.com/FStarLang/karamel, commit b661e7f4e34c, `krmllib/Spec.Loops.fst` (`seq_map`, `seq_map2`); and FIPS 180-4 (August 2015, https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf), FIPS 198-1 (July 2008, https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.198-1.pdf) and RFC 2104 (https://www.rfc-editor.org/rfc/rfc2104.txt), against which the twin was read.

```
c517c468fc7f8d83319dd8b3743923f6891e0dfbaf7c57a874758c8f39b98564  third_party/libcrux/LICENSE
f8a467defcece72b9000f5d32eb47ac483c88e8af9924540c39257006bfb985b  third_party/libcrux/hmac-hacl.rs
432534692e3ecd195e75f7e3cff8aa26cf267f9b9712ea73fbca52d1e9c30dda  third_party/libcrux/sha2-hacl.rs
6cef457d53914cd119cb6ccbf8c8e6ee7f641700e7ec49800053c85a0e0acc21  third_party/libcrux/fstar-uint128.rs
d2ab072e51ea3f73c0860c62eaa520b4a53216325c4c70ef5bf7625e747b4ad5  third_party/libcrux/lowstar-endianness.rs
49a59e4d5ee00921ff918e934ebc246fd30c631e65b43b8acdc6a2053801bf9a  third_party/libcrux/streaming_types.rs
c5accbbd8546e94c34aed24afe689a617627d18eed5a6c48277e48db57c23851  third_party/hacl-star/LICENSE
40476093820e149064664e7d6885f965c9acaccdc2034d9b827ef2fc7102583e  third_party/hacl-star/Spec.Agile.HMAC.fst
8e5fa1ddbd7f375323852d0da6f1848dbab57f0bfadbeeeed052526db647022f  third_party/hacl-star/Spec.Agile.HMAC.fsti
705fd3651671d106afa556edf0533e65cb0f85c6a6a45c5221859f7e1920bace  third_party/hacl-star/Spec.Hash.Definitions.fst
0ba0bb88b334356847501b9b17e51f60cad6f6c8bf091bea17236f1405633823  third_party/hacl-star/Spec.Hash.MD.fst
6112068d655103d318d7a4dcd829dc1c021ceb384043e8f56e91d607159bb03f  third_party/hacl-star/Spec.SHA2.Constants.fst
c7149057a9f3b36599b1363700cd7bb1da9efe7c820ab439635111de0b269c5c  third_party/hacl-star/Spec.SHA2.fst
594fdf6aba685e70bf6b1c5d9ebed2fdd1c291e66b7a228bb752c8259c3cfef8  third_party/hacl-star/Spec.SHA2.fsti
418c3837d38f249d6668146bd0090db24dd3c02d2e6797e3de33860a387ae4bd  testdata/cavp/hmactestvectors.zip
929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8  testdata/cavp/shabytetestvectors.zip
fb7562e60ae3d7baa070dbf69c726c8b6be1fbc4ea963b21d5e5c7764beb4cac  testdata/acvp/HMAC-SHA2-384-1.0-expectedResults.json
47a2937d640dd0bc06770c6f42ccf34b5c66d3ee14de788166e5858992c2ff11  testdata/acvp/HMAC-SHA2-384-1.0-internalProjection.json
6eca0b059800d60e6d8f68cbf36c4bc36ae312cc014e93199613b89e4a1e08ac  testdata/acvp/HMAC-SHA2-384-1.0-prompt.json
d2d2731b57d1d63246f0ed6b5e198afcc07ae82ab73cbd298f3772ddfd220835  testdata/acvp/HMAC-SHA2-512-1.0-expectedResults.json
7ec25d51a11b12531c92e8b8e21bc5317546e1ce931e2a670db2573bd5664fbf  testdata/acvp/HMAC-SHA2-512-1.0-internalProjection.json
bde40acd7b5fd1cb04b042f7d3448603af54432c334184c65c8a5e2667cb1817  testdata/acvp/HMAC-SHA2-512-1.0-prompt.json
97fdff09736d25e264bf14e0f83109db173296115d3231e2181928daea44522f  testdata/acvp/SHA2-384-1.0-expectedResults.json
b22d80da99444af78feecaaae49493ee6189f1e6675e49db8764fb77bf16e847  testdata/acvp/SHA2-384-1.0-internalProjection.json
5c3c70d38030a295960b424d758af4189560eb28bc566eff981ee21bfe563368  testdata/acvp/SHA2-384-1.0-prompt.json
1090b3c115b283f55e7d43596da631d1acb33dc7d9153104c5fbcfaf1e12bb8e  testdata/acvp/SHA2-512-1.0-expectedResults.json
2b514c517a2ef150d240efc52fdb2c4127925f0b4291b5a5b9153515e0ec7478  testdata/acvp/SHA2-512-1.0-internalProjection.json
02b393b7e6e0f09fa1f9ee1f5b16abcbfec3b0352a1642b211b77b757d17a88b  testdata/acvp/SHA2-512-1.0-prompt.json
776688ef7b6e4dd18ce203ee7d9ee45c6c597248f6c00ec70bdbd59176109e05  testdata/acvp/SHA2-256-1.0-expectedResults.json
a7e0bf4f5c661f1787b343bf3ae1a809b1e62f8fb2c8a627791510d03a570a6c  testdata/acvp/SHA2-256-1.0-internalProjection.json
9c4ec74e526cced84cd6dfdf130f2908e2d340b45ea5d9ea0a4019987ee49dac  testdata/acvp/SHA2-256-1.0-prompt.json
58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd  testdata/wycheproof/LICENSE
28b9776e979dd755d852ca471043ea6cedce8b15f7a28abdf6ea9efd982b43c0  testdata/wycheproof/hmac_sha384_test.json
b6c90477bdb4a6fc8ee3d1f7b2c0b69a8dfffab34718abaa6cabd71cc2ba1207  testdata/wycheproof/hmac_sha512_test.json
72178527ce93500e730bc8eb182b857e583096d652b64ece0879c52ba1df973b  rfc4231.txt (RFC 4231, as read; not in this repository)
7006b6549dad2fc8c6f29417a921f2e48208157ef496a7e1e1d7d17c5cc1e7db  SHA256.pdf (NIST's SHA-256 examples, as read; not in this repository)
64d5245a9101929025336e470e3737f118704001249d503c85a86e19fe9fbb01  rfc2104.txt (RFC 2104, as read; not in this repository)
0455b406d89648d20cbde375561e19c245b9815e894164c2670772e3d54deb82  NIST.FIPS.180-4.pdf (as read; not in this repository)
67661ba1407b391c799ff407471de18f36697af51d78a777e817c067ac30da23  NIST.FIPS.198-1.pdf (as read; not in this repository)
c218f4fe43d876c6e7013843811cdc7145d109c4067ea3c30b043c614801134a  license.html (https://www.nist.gov/open/license, as read on 20 December 2026; not in this repository)
99eb4fe34753c30c6255afb95c1ed4c00a113f7b4b22a32ce2594729d03e4200  specs/Spec.Agile.Hash.fst (HACL*, read; not in this repository)
a0a80f096e64b20654b7d2b05c74f621cf2124e4c45b552cbb955c3cabc7df72  specs/Spec.Agile.Hash.fsti (HACL*, read; not in this repository)
02ccd1c25919420278c6606e53105efce3b23fbca531df1b0fa00eca301adbc2  lib/Lib.UpdateMulti.fst (HACL*, read; not in this repository)
ad564e5992fef4566d1674569b26221965e6b81e935fca1a994953632529aefa  lib/Lib.IntTypes.fst (HACL*, read; not in this repository)
389792e9226efeec10da39ac3d8d69e2ec7899d915eaf52a2d32f97975c5d442  lib/Lib.IntTypes.fsti (HACL*, read; not in this repository)
4903fc02029ee1aae1f4098242cce8cb0356229ba82665a03134ce6ff7e32b34  lib/Lib.ByteSequence.fst (HACL*, read; not in this repository)
9363b750751d5695c284d5b626ca3048fe13237d879bbeba771cdb4e676a3e0d  lib/Lib.ByteSequence.fsti (HACL*, read; not in this repository)
a36e1f9ceb56e791a9895071e056e0dfdc2a59a4dd12726feeddffa4de7e7708  lib/Lib.Sequence.fst (HACL*, read; not in this repository)
50174205ad8b557d85d0ef7a2b537080e9980a28149cef6147dcefe30f98d98f  lib/Lib.Sequence.fsti (HACL*, read; not in this repository)
80b1c3f2d3b0ef4ad6ef9495b7eaeedb8953f5082b48cf26d30e140a3c01940d  lib/Lib.LoopCombinators.fst (HACL*, read; not in this repository)
bfa7542f66eb4609835e4fa7c57a83e1b87240e8d90d0b93b8645e1a9f393e84  lib/Lib.LoopCombinators.fsti (HACL*, read; not in this repository)
b24df8b05935c03ecce626724a153dd8741c6976e78b9cb52cc4a4f19b1622c4  code/sha2-mb/Hacl.Spec.SHA2.fst (HACL*, read; not in this repository)
adba5ca5d5c54e1b9c0f1a10c4e98f58667d2021141c85d10fe2738501b8bb60  krmllib/Spec.Loops.fst (KaRaMeL, read; not in this repository)
```
