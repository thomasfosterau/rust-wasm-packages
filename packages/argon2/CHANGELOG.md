# @thomasfosterau/argon2

## 0.3.0

### Minor Changes

- 211c873: `verifyPassword` now caps what a stored hash can make it spend, with the same limits as `verify` (128 MiB, 10 iterations, 8 lanes by default), and returns `false` for a hash above them instead of computing it. Pass a second argument to raise them: `verifyPassword({ hash, password }, { maxIterations: 20 })`.

  Every function now refuses a password over 4096 UTF-8 bytes before it reaches the module, whose memory never shrinks: `hash` and `verify` throw `invalid-parameters`, `hashPassword` rejects with it, and `verifyPassword` returns `false`. `hash` and `verify` take a `maxPasswordBytes` option for longer passwords.

- 2ff93d0: `hash` takes argon2's secret key (`secret`, a pepper that is never written into the PHC string) and associated data (`associatedData`, written as `data=`), and `verify` takes the `secret` again. New `deriveKey(password, { salt, length, ...options })` returns the raw argon2 output for key derivation. The RFC 9106 test vectors pass, and the output matches Node's `crypto.argon2Sync`.
- 446af56: A password string holding a lone surrogate is refused (`invalid-parameters`; `verifyPassword` returns `false`) instead of being hashed with each lone surrogate replaced by U+FFFD, which made such strings verify against each other's hashes. Pass a `Uint8Array` to hash exact bytes.
- f263128: The module gives grown memory back. After a call that leaves its memory larger than a high-water mark (38912 KiB by default, twice the default profile), the instance is dropped, its memory wiped, and the next call runs on a fresh, small instance, which costs that call about 0.6 ms. `setMemoryHighWaterMark(kib)` moves the mark (`Infinity` turns it off), and `release()` gives the memory back at once.
- 04a876e: **Breaking:** the wrapper now talks to the wasm through wasm-bindgen glue instead of a hand-written C ABI, and the `wasmModule` export is removed along with the ABI it exposed (`alloc`, `dealloc`, `last_ptr`, `hash_with`, `verify_with`). `hash`, `verify`, `hashPassword` and `verifyPassword` are unchanged. The wasm is still embedded, compiled once at module scope and run synchronously, so the package keeps working on Workers; a trapped instance is still wiped and replaced.

### Patch Changes

- 96abfc2: `hash` and `hashPassword` now fail with a typed `Argon2Error` (`invalid-parameters`, or `internal` for a failed allocation) when the module refuses to hash, instead of `internal` wrapping a plain `Error`, and an exception that is not a WebAssembly trap no longer retires the instance.
- 0d7571b: `verifyPassword` (and the wasm `verify` export) now read a stored hash with no `v=` field as argon2 version 16, as the encoding means and as `verify` already did. Such a hash used to be recomputed at version 19, so the correct password was rejected.
- 0d7571b: The embedded wasm is now passed through `wasm-opt -O3`, which makes it about 10% smaller (76 KB to 68 KB) with the same output and the same per-hash time.
- a8c24c3: Nothing derived from the password now outlives a call in the module's memory. argon2 freed its working memory without wiping it, and its first blocks are enough to recompute a digest without the password; the module's allocator now zeroes everything it frees. The Blake2b hasher's buffer is wiped too, and each call overwrites the stack its work used.

## 0.2.0

### Minor Changes

- a910cac: Add `hash` and `verify`: synchronous functions that take the argon2 parameters and report why a verification could not be done.

  - `hash(password, options?)` chooses the variant (`argon2id` by default, `argon2i`, `argon2d`), the memory, iteration and parallelism costs, the digest length, and the salt (supplied, or generated at a chosen length). Out-of-range arguments are rejected before any work is done.
  - `verify(password, hash, options?)` returns `true` or `false` for a match or a wrong password, and throws an `Argon2Error` whose `code` is `malformed-hash`, `unsupported-hash`, `invalid-parameters` or `internal` for everything else. It refuses a stored hash that asks for more than 128 MiB of memory, 10 iterations or 8 lanes — limits a caller can change — so a corrupt or hostile hash cannot make verification expensive.
  - `wasmModule` exports the compiled `WebAssembly.Module`, with its C ABI documented, so an adapter no longer needs to embed the wasm bytes itself.
  - Passwords may be passed as a `Uint8Array`. Password and salt copies are wiped from the module's memory after use, and an allocation the runtime cannot make now fails with an `Argon2Error` and leaves later calls working.

  `hashPassword` and `verifyPassword` are unchanged: their output is pinned, byte for byte, to hashes written by 0.1.1. The one difference is on their failure path: when the runtime cannot allocate the memory a hash asks for, they now reject with an `Argon2Error` whose code is `internal` — the trap is its `cause` — where 0.1.x let the raw `WebAssembly.RuntimeError` through.

  On Cloudflare Workers the package needs a compatibility date of 2025-06-01 or later, or the `allow_eval_during_startup` flag. That was already true of 0.1.x; it is now documented and tested against the real `workerd` runtime.

### Patch Changes

- e5ac0d0: Build on version 0.6 of the RustCrypto `argon2` crate (from 0.5.3).

  Hashes are unchanged, byte for byte, and so are the results and error codes of `hash`, `verify`, `hashPassword` and `verifyPassword`.

- 2b007b3: Ship `CHANGELOG.md` in the published tarball, so the release notes can be read from `node_modules`.

  Packaging only; no change to the API or the compiled wasm.

- 875e4c3: Shorten the README to what the package is, how to install it and one example, with absolute links to the design notes, architecture and changelog on GitHub.

  Documentation only; no change to the API or the compiled wasm.

## 0.1.1

### Patch Changes

- 02f711e: Fix the `verifyPassword` usage example in the README.

  It showed positional arguments (`verifyPassword(phc, password)`), but the function takes a single object: `verifyPassword({ hash, password })`. Copying the old example silently returned `false` for a correct password — indeed `verifyPassword` never throws by design (so a legacy or corrupt stored hash fails verification rather than failing the request), which means a wrong argument shape looks exactly like a wrong password.

  Documentation only; no change to the API or the compiled wasm.

## 0.1.0

### Minor Changes

- f7fc6cc: Initial release.

  argon2id password hashing for edge runtimes — the RustCrypto `argon2` crate compiled to `wasm32-unknown-unknown` and embedded in the published bundle as a base64 constant, so consumers need no Rust toolchain and no bundler-specific asset handling.

  Built for Cloudflare Workers specifically: the wasm is instantiated once at module scope (workerd forbids synchronous `WebAssembly.Module` construction inside a request) and the hashing is synchronous (workerd has no async task pool), with `Promise`-returning exports so it drops into contracts that expect async.

  Parameters are OWASP's memory-constrained argon2id recommendation — 19 MiB, 2 iterations, parallelism 1 — encoded into every PHC string, with `verifyPassword` reading cost parameters from the stored hash so they can be raised without invalidating existing hashes.

  Extracted from `thomasfosterau/website`, where it had been in production use; its pre-extraction git history is preserved.
