# `@thomasfosterau/bcrypt`

Design notes for the bcrypt package. For installation and usage, see its [README](../packages/bcrypt/README.md).

## Why this exists

Users moved over from older systems often arrive with bcrypt hashes. Without a verifier, the only way to move them is a forced password reset. If the old hash is checked once at sign-in and a fresh hash (argon2id, say) is stored in its place, users move over without noticing. This package is that check: the [`bcrypt`](https://crates.io/crates/bcrypt) crate's raw bcrypt compiled to `wasm32-unknown-unknown`. It follows the same shape and the same three platform constraints as [`@thomasfosterau/argon2`](argon2.md) and [`@thomasfosterau/scrypt`](scrypt.md) ([ARCHITECTURE.md](ARCHITECTURE.md)).

It verifies only. New passwords should be hashed with something that is not limited to 72 bytes and is memory-hard, so the package does not offer bcrypt hashing.

On speed, the wasm build is no faster than [bcryptjs](https://www.npmjs.com/package/bcryptjs), a pure-JavaScript bcrypt. V8 compiles bcrypt's 32-bit Blowfish rounds well, and on Node 26 the two take about the same time (see [Cost](#cost)). This package offers other things instead:

- the same API shape and errors as the other packages here;
- a cost limit enforced before any work starts;
- a constant-time comparison;
- a password that never leaves a copy in long-lived memory (see [Memory](#memory)).

## `verify`

```ts
verify(password: string | Uint8Array, stored: string, options?: { maxCost?: number }): boolean
```

It returns `true` or `false`. A string password is hashed as UTF-8. To check bytes that some other encoder produced, pass a `Uint8Array`. A string with a lone surrogate has no UTF-8 form, so it is refused with `invalid-parameters`.

`isBcryptHash(value)` reports whether a stored value has the form `verify` accepts. It does no work and never throws, so it can route a stored value to the right verifier, or report that a stored value needs rehashing.

### Errors

`verify` throws `BcryptError`, whose `code` is one of:

| `code`               | Meaning                                                                                                                                                           |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `invalid-parameters` | An argument has the wrong type or is out of range.                                                                                                                |
| `malformed-hash`     | The stored value is not a bcrypt hash: it has the wrong length, its cost is not two digits from 04 to 31, or it has a character outside bcrypt's base64 alphabet. |
| `unsupported-hash`   | The stored value is another kind of hash (`$2x$`, `$2$`, argon2, scrypt, …), or its cost is above `maxCost`.                                                      |
| `internal`           | The computation failed. The original error is the `cause`.                                                                                                        |

A wrong password is not an error: `verify` returns `false`. The parsing is done in Rust and returns a refusal code; it never panics across the boundary. `tests/properties.test.ts` passes random strings as the stored value and checks that only typed errors come back.

### Cost

Each step of bcrypt's cost factor doubles the work. `maxCost` defaults to 14, which is two steps above the common 10 to 12. A stored hash above the limit is refused before any work is done, so a hostile stored value of cost 31 cannot stall a request. Measured on Node 26, on one 4-vCPU x86-64 development machine:

| Cost | This package | bcryptjs |
| ---- | ------------ | -------- |
| 10   | about 70 ms  | 64 ms    |
| 11   | 139 ms       | 128 ms   |
| 12   | 279 ms       | 257 ms   |
| 13   | 557 ms       | 513 ms   |

This is all CPU time, and a Worker has a CPU-time limit per request. Lower `maxCost` to the highest cost your imported hashes use.

## Which hashes verify

- **The 72-byte limit.** bcrypt reads at most 72 bytes of key: the password, a terminating NUL, then the cut. A password that matches the right one in its first 72 UTF-8 bytes verifies, as it does in OpenBSD, bcryptjs, Python's `bcrypt` and the `bcrypt` crate. A string is encoded only as far as the cut, so a huge string costs nothing extra. A multi-byte character can straddle the cut, and then only its leading bytes count.
- **`$2a$`, `$2b$`, `$2y$`.** All three are verified the way OpenBSD's `$2b$` is. The tests cover these vectors, which all pass:
  - jBCrypt's and crypt_blowfish's ASCII vectors;
  - crypt_blowfish's 8-bit vector under `$2b$` and `$2y$`;
  - the `bcrypt` crate's hashes from Python and Node;
  - bcryptjs's output, through the property tests, for all three prefixes.
- **What does not verify.** PHP's crypt_blowfish (from 5.3.7) adds a countermeasure to `$2a$` hashes whose passwords contain particular byte sequences at or above 0x80. Such a hash fails here, as it does in every OpenBSD-compatible implementation. ASCII passwords are not affected, and neither are `$2y$` hashes, which PHP has written by default since 5.3.7. `$2x$` hashes (crypt_blowfish's marker for its pre-2011 sign-extension bug) are refused as `unsupported-hash`.
- **Spare bits.** The last character of the salt and of the digest each carry bits that bcrypt drops. As in OpenBSD's decoder, they are ignored, so two strings that differ only in those bits verify alike.

## Memory

- **The password.** It is cut to 72 bytes in JavaScript, and only that copy enters the module. The copy is wiped after the call, and so is the encoded string it came from. The module's allocator zeroes everything it frees, which covers the glue's copies. The padded key and the Blowfish state keyed with it live in the stack frame of a function that is never inlined. Before returning, `verify` overwrites the 64 KiB of stack below it, which covers that frame. `tests/wipe.test.ts` checks memory after a match, a mismatch and a refusal. A JavaScript `string` cannot be wiped, so a caller who needs that passes a `Uint8Array`. The caller's own array is never changed.
- **Footprint.** bcrypt needs about 4 KiB, so the module's memory never grows past its first page. Unlike in argon2 and scrypt, there is no high-water mark to manage.
- **A trap.** None is expected, since nothing large is allocated. If one happens anyway, it is handled as in the other packages: the instance is dropped and wiped, the call fails with `internal`, and the next call runs on a fresh instance.

## On Cloudflare Workers

The wasm is compiled while the module is being evaluated. Workers allows this only from compatibility date **2025-06-01**, or with the `allow_eval_during_startup` flag. `tests/workerd.test.ts` runs the built package inside `workerd` and checks these cases:

- verification inside a `fetch` handler, including a cost-10 hash written by bcryptjs;
- overlapping requests;
- the typed errors;
- the same compatibility-date matrix as argon2 and scrypt.

## The boundary

As in argon2 and scrypt, the wrapper talks to the module through wasm-bindgen glue (`--target web`). The glue is built by the `wasm-bindgen` CLI at the crate's exact version in `Cargo.lock`. The crate is built with no features, so `getrandom` and `alloc` stay out. The module imports only two functions, both from `./bcrypt_bg.js`: `__wbindgen_init_externref_table`, and the one that turns a refusal into a thrown number. `tests/module.test.ts` fails if another import appears.
