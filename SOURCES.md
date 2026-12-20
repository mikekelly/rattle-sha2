# Sources

Fetched on 20 December 2026, pinned to these commits. SHA-256 of each file follows.

- `third_party/libcrux/`: Cryspen libcrux, https://github.com/cryspen/libcrux, commit ba253df469d8: `crates/algorithms/sha2/src/hacl.rs` (as `sha2-hacl.rs`) and `crates/algorithms/hmac/src/hacl/hmac.rs` (as `hmac-hacl.rs`), Rust generated from HACL*'s verified SHA-2 and HMAC, and `LICENSE`. Apache License 2.0.
- `third_party/hacl-star/`: HACL*, https://github.com/hacl-star/hacl-star, commit f557259007db, `specs/Spec.SHA2.fst(i)`, `Spec.SHA2.Constants.fst`, `Spec.Hash.Definitions.fst`, `Spec.Hash.MD.fst` and `Spec.Agile.HMAC.fst(i)`, the F* specifications that HACL*'s proofs target, and `LICENSE`. Apache License 2.0.
- `testdata/cavp/`: NIST CAVP, https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip and .../mac/hmactestvectors.zip (SHAVS byte-oriented vectors, and HMAC). From the National Institute of Standards and Technology.
- `testdata/acvp/`: NIST ACVP-Server, https://github.com/usnistgov/ACVP-Server, commit c719d09ba78c, `gen-val/json-files/` SHA2-384-1.0, SHA2-512-1.0, HMAC-SHA2-384-1.0, HMAC-SHA2-512-1.0. From the National Institute of Standards and Technology; its notice is in `third_party/acvp/NOTICE.txt`.
- `testdata/wycheproof/`: C2SP Wycheproof, https://github.com/C2SP/wycheproof, commit cb2308fa39a7, `testvectors_v1/hmac_sha384_test.json`, `hmac_sha512_test.json`, and its `LICENSE`. Apache License 2.0.

```
c517c468fc7f8d83319dd8b3743923f6891e0dfbaf7c57a874758c8f39b98564  third_party/libcrux/LICENSE
f8a467defcece72b9000f5d32eb47ac483c88e8af9924540c39257006bfb985b  third_party/libcrux/hmac-hacl.rs
432534692e3ecd195e75f7e3cff8aa26cf267f9b9712ea73fbca52d1e9c30dda  third_party/libcrux/sha2-hacl.rs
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
58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd  testdata/wycheproof/LICENSE
28b9776e979dd755d852ca471043ea6cedce8b15f7a28abdf6ea9efd982b43c0  testdata/wycheproof/hmac_sha384_test.json
b6c90477bdb4a6fc8ee3d1f7b2c0b69a8dfffab34718abaa6cabd71cc2ba1207  testdata/wycheproof/hmac_sha512_test.json
```
