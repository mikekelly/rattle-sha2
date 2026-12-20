# Porting notes: HACL*'s SHA-2 and HMAC, as libcrux ships them, to Rattle

The port follows libcrux's `crates/algorithms/sha2/src/hacl.rs` and
`crates/algorithms/hmac/src/hacl/hmac.rs` (commit `ba253df469d8`, in
[third_party/libcrux/](../third_party/libcrux/) as `sha2-hacl.rs` and `hmac-hacl.rs`), which
KaRaMeL generated from HACL*'s verified F*, with the helpers they call from libcrux's
`hacl-rs` crate (`fstar/uint128.rs`, `lowstar/endianness.rs`, `streaming_types.rs`). It keeps
their functions, names, arithmetic and the order in which they run, so that the two can be read
side by side. Here is what changed, and why.

## Not ported

- SHA-224 and SHA-256: their constants, compression function, padding, finishes, one-shot
  hashes and streaming functions, and `compute_sha2_256` (HMAC-SHA-256). Only the 64-bit half
  of libcrux's file is ported: SHA-384 and SHA-512, which share the compression function.
  SHA-512/224 and SHA-512/256 are not in libcrux's file, and not here.
- `copy_512` (a copy of a streaming state) and the type aliases `state_t_384`, `state_t_512`.

## Changed for Rattle

| libcrux | Rattle port | Why |
|---|---|---|
| States as `&mut [u64]` and `&[u64]` slices of 8 words (`sha512_init`, `sha512_update`, `sha512_update_nblocks`, `sha512_update_last`, `sha512_finish`) | `[u64; 8]` arrays | Fixed lengths need no length preconditions. The words, and what is computed from them, are the same. |
| The 80 rounds as 5 groups of 16, by `krml::unroll_for!(5, …)` and `krml::unroll_for!(16, …)`, with the round and the update of the schedule written out in the loop body | `for i in 0u32..5u32` and `for i0 in 0u32..16u32`; the round is `shuffle_core(k_t, ws_t, hash)` and the update of the 16-word window `ws_next(&mut ws)`, each `#[inline(always)]` | The macro expands to the same statements, in the same order. HACL*'s Low* code has these two functions (KaRaMeL inlined them), and HACL*'s `Hacl.Spec.SHA2` specifies them as `shuffle_core_pre` and `ws_next`; a function with a contract is what the proof steps over. Inside them the expressions are libcrux's. |
| `ws` zeroed, then 16 stores of `load64_be(&b1[8k..])` | The 16 loads as libcrux has them, then `let mut ws: [u64; 16] = [u, u0, …, u14]` | The same 16 words, as one value. |
| `hash_old` zeroed, then `copy_from_slice` from `hash` | `let hash_old: [u64; 8] = *hash` | The same copy. |
| The last step, `krml::unroll_for!(8, …)` storing `hash[i].wrapping_add(hash_old[i])` | `*hash = [h[0].wrapping_add(hash_old[0]), …]` | The same eight sums, as one value. |
| The round's eight stores `hash[0] = a1; …; hash[7] = h12` | `*hash = [a1, b10, c1, d1, e1, f1, g1, h12]` | The same. |
| `x.wrapping_shl(50u32) \| x.wrapping_shr(14u32)` and the like, by constants below 64 | `x << 50u32 \| x >> 14u32` | For amounts below 64 the two are the same; `<<` drops the bits that leave the word, as `wrapping_shl` does. |
| Word arithmetic `wrapping_add`, `!`, `&`, `^`, `\|` | Kept | Addition modulo 2^64 is what SHA-2 means (FIPS 180-4 §3.2). |
| Lengths as `u32` (`len` in `sha512_update_nblocks` and `sha512_update_last`, `input_len` in `hash_384`/`hash_512`, `chunk_len` in `update_384_512`, `key_len` and `data_len` in HMAC), passed beside their slices | `usize`, taken from the slices' `len()` | HACL* limits one-shot inputs to fewer than 2^32 bytes. Here a message or key may be any slice. The streaming state still counts in `u64`, as HACL*'s does. |
| `wrapping_div`, `wrapping_rem`, `wrapping_mul`, `wrapping_sub` and `wrapping_add` on lengths and indices | Checked `/`, `%`, `*`, `-`, `+` | HACL*'s F* proves that these do not wrap; Rattle proves it again, as goals. Rattle adds no check at run time. |
| `fstar::uint128::add`, which is `x.wrapping_add(y)` | `add(x, y)` with `requires { x + y < 2 ^ 128 }` | A checked addition, proved at each call. |
| `reset_384` and `reset_512` set the block state and the total, and leave the buffer | Kept, and so documented: the old bytes stay in the buffer, and no longer count, since none is buffered for a total of 0 | |
| `fstar::uint128::shift_left(x, y)`, `x.wrapping_shl(y)`, which shifts by y mod 128 | `x << y` with `requires { y < 128 }` and `ensures { result ≡ x * 2 ^ y % 2 ^ 128 }` | The helper's domain is now shifts below 128, where the two agree. Its one caller shifts by 3. |
| `lowstar::endianness::load64_be(bytes)`: `u64::from_be_bytes(bytes[0..8].try_into().unwrap())` | `u64::from_be_bytes([bytes[0], …, bytes[7]])`, with `requires { 8 ≤ length bytes.now }` | `try_into().unwrap()` would need a proof that it never fails; the array literal is the same bytes. |
| `store64_be(bytes, x)`: `bytes[0..8].copy_from_slice(&u64::to_be_bytes(x))` | Eight stores of `x.to_be_bytes()`'s bytes | The same writes. |
| `store128_be(bytes: &mut [u8], x)` | `store128_be(bytes: &mut [u8; 16], x)`, `*bytes = x.to_be_bytes()` | Its one caller passes a 16-byte array. |
| `sha512_update_last`'s `last` split by `split_at(0)` and `split_at(128)`, and the chain of `let` copies of the halves | Kept | |
| `sha384_finish` and `sha512_finish` write `h[0..48]` or `h[0..64]` of `h: &mut [u8]` | Kept, with `requires { 48 ≤ length h.old }` (or 64); the contract says what the rest of `h` keeps | HMAC writes its inner hash into the first 48 or 64 bytes of `ipad`, as libcrux does. |
| `hash_384(output, input, input_len)` and `hash_512` | `hash_384(output: &mut [u8], input: &[u8])`, writing the first 48 (or 64) bytes of `output`, which must have them | The length is the slice's. |
| `streaming_types::state_64`, with public fields | `hacl::state_64`, the same fields, private to the crate, `#[derive(Drop)]` | The public types `Sha384` and `Sha512` wrap it (below). |
| `streaming_types::error_code` | Kept, four variants | Only `Success` and `MaximumLengthExceeded` occur. |
| `update_384_512` binds `block_state` to the state's field once, before its branches, and `buf` within each branch (`sha2-hacl.rs` lines 987–998, 1011, 1046 and 1057), holding them across several statements | Names `state.block_state` and `state.buf` at each use | The same reads and writes; borrows of a field that last one statement are simpler to prove than borrows held across statements. |
| `#[inline]` on `update_384_512` | Not marked | |
| `sha512_init` and `sha384_init` copy the eight words by `krml::unroll_for!(8, …)`, through `split_at_mut(0)` | `*hash = h512` (or `h384`) | The same eight words, as one copy. |
| `sha512_finish` and `sha384_finish` store the eight words by `krml::unroll_for!(8, …)` | `for i in 0u32..8u32 { store64_be(&mut hbuf[(i * 8u32) as usize..], st[i as usize]) }` | The same eight stores, in order. |
| `fstar::uint128`'s helpers, with no attribute | `#[inline(always)]` | They are one operation each. |
| `digest_384`'s `tmp_block_state` zeroed, then `copy_from_slice` | `let mut tmp_block_state: [u64; 8] = *block_state` | The same copy. |
| HMAC's pair `__uint32_t_uint32_t { fst, snd }` | A tuple `(usize, usize)` | The same two numbers. |
| HMAC's `lowstar::ignore::ignore(zeroes.1)` | Dropped | It does nothing. |
| HMAC's `krml::unroll_for!(8, …)` copying `h384` (or `h512`) into `st` | `hash_sha2::sha384_init(&mut st)` (or `sha512_init`) | The same eight words. |
| HMAC's `dst: &mut [u8]`, which "must point to 48 bytes" | `requires { 48 ≤ length dst.old }`, and the MAC goes in the first 48 | The documented precondition, stated and proved at each call. |
| `#[inline(always)]` on `compute_sha2_384` and `compute_sha2_512` | Not marked | |
| `.zeroize()` of temporaries: `hash_old`, `ws`, `last`, `hbuf`, `tmp_block_state`, `st`, and HMAC's `key_block`, `ipad`, `opad`, `st` | Dropped | Rattle has no volatile write, and a store of zeros to a local that is never read again may be removed by the optimizer, so keeping them would claim a wipe that nothing ensures. The port leaves its temporaries on the stack. Nothing here wipes secrets. |
| No contracts | `requires` and `ensures` on every function, and loop invariants in `sha2/proofs/Invariants.antt` | The proofs need them; the README says what they claim. |
| HACL*'s names (`hash_384`, `compute_sha2_384`, `malloc_384`, `update_384`, `digest_384`, `reset_384`) as the interface | Private; the crate's root exports `sha384`, `sha512`, `hmac_sha384`, `hmac_sha512` and the types `Sha384` and `Sha512` | These have no preconditions and take fixed-size outputs. `Sha384` and `Sha512` keep SHA-384's and SHA-512's states apart, which HACL*'s shared `state_64` does not, and turn `error_code` into a `bool`. |

Unchanged: every expression of the round and of the message schedule and its order, the
constants, the padding's three writes into `last` and the choice of one or two blocks, the
streaming state's three branches and their arithmetic on lengths, `digest`'s use of a copy of
the state, and HMAC's key block, pads and the order of its calls.

## How the proofs follow the code

- The compression function: `shuffle_core` is the twin's `shuffle_core_pre`, and `ws_next` is
  HACL*'s `ws_next` (in `sha2/specs/Code.antt`, from `Hacl.Spec.SHA2`). `sha512_update`'s loop
  invariant says that before group i the state has had 16i of the twin's rounds, and the window
  holds words 16i to 16i + 15 of the twin's schedule `ws_pre` (`sha2/proofs/Window.antt`).
- The padding: after `sha512_update_last`'s three writes, its first one or two blocks are the
  message's last bytes followed by the twin's `pad` (`sha2/proofs/Padding.antt`).
- The streaming state: `specs.absorbed a block_state buf total m` (`sha2/specs/Code.antt`)
  says that the state has absorbed the message m: its total is m's length, the block state has
  processed all of m but the buffered bytes, and the buffer begins with them. Each of
  `update_384_512`'s branches keeps it, for m followed by the chunk
  (`sha2/proofs/Streaming.antt`).
