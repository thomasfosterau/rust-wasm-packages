# `@thomasfosterau/argon2`

Design notes for the argon2id package. For installation and usage, see its [README](../packages/argon2/README.md).

## Why this exists

Node-native argon2 bindings don't run on workerd, and hash-wasm, the usual WebAssembly alternative, compiles its module inside the request, which Workers refuses ([benchmarks](benchmarks.md#workerd)). The package is the RustCrypto [`argon2`](https://crates.io/crates/argon2) crate compiled to `wasm32-unknown-unknown`, built around the three platform constraints in [ARCHITECTURE.md](ARCHITECTURE.md): the hashing is synchronous, the wasm is instantiated once at module scope, and the bytes are embedded as a base64 constant rather than imported as an asset.

The functions return `Promise`s so they drop into password-hashing contracts that expect async (Better Auth's `emailAndPassword.password.{hash,verify}`, for one), but the work underneath is synchronous.

## Two pairs of functions

|                      | `hashPassword` / `verifyPassword`                   | `hash` / `verify`                                   |
| -------------------- | --------------------------------------------------- | --------------------------------------------------- |
| Returns              | a `Promise`                                         | the value, synchronously                            |
| Variant              | argon2id                                            | argon2id (default), argon2i, argon2d                |
| Costs, salt, digest  | fixed (see [Parameters](#parameters))               | chosen by the caller                                |
| A bad stored value   | `false`                                             | an `Argon2Error` with a `code`                      |
| A costly stored hash | `false` above the [limits](#limits-on-verification) | refused above the [limits](#limits-on-verification) |
| Password             | a `string`                                          | a `string` or a `Uint8Array`                        |

`hashPassword` and `verifyPassword` are unchanged from 0.1.x, byte for byte: the tests pin their output to hashes the published 0.1.1 package wrote. One thing about their failure path did change: when the runtime cannot allocate the memory a hash asks for, they now reject with an `Argon2Error` whose code is `internal` (the trap is its `cause`) where 0.1.x let the raw `WebAssembly.RuntimeError` through, and the calls after it work. With no options, `hash` writes exactly what `hashPassword` writes.

```ts
import { Argon2Error, hash, verify } from "@thomasfosterau/argon2";

const stored = hash(password, { memoryKiB: 65_536, iterations: 3, parallelism: 4 });

try {
  if (!verify(password, stored)) return "wrong password";
} catch (error) {
  if (error instanceof Argon2Error) return error.code; // why it could not be checked
  throw error;
}
```

### Options for `hash`

| Option           | Default      | Allowed                                      |
| ---------------- | ------------ | -------------------------------------------- |
| `variant`        | `"argon2id"` | `"argon2id"`, `"argon2i"`, `"argon2d"`       |
| `memoryKiB`      | 19456        | an integer from 8 × `parallelism` to 4194303 |
| `iterations`     | 2            | an integer from 1 to 4294967295              |
| `parallelism`    | 1            | an integer from 1 to 16777215                |
| `hashLength`     | 32           | 10 to 64 bytes, what a PHC string can carry  |
| `salt`           | generated    | a `Uint8Array` of 8 to 48 bytes              |
| `saltLength`     | 16           | 8 to 48 bytes; not together with `salt`      |
| `secret`         | none         | a `Uint8Array` of up to 32 bytes             |
| `associatedData` | none         | a `Uint8Array` of up to 32 bytes             |

Anything else is rejected with `invalid-parameters` before the wasm module is entered. `parallelism` sets the number of lanes, which changes the digest; the lanes are computed one after another on the calling thread, so it does not make hashing faster.

Hashes are always written at argon2 version 19 (0x13). `verify` also accepts version 16 (0x10), and reads a hash with no version field as version 16, as the argon2 encoding specifies.

### A secret and associated data

`secret` is argon2's secret key `K` and `associatedData` its associated data `X` (RFC 9106 §3.1). Both feed the digest. The secret is the specified way to pepper a password hash: keep it out of the database, and pass it to `verify` again (`verify(password, stored, { secret })`), because it is never written into the PHC string. A hash written with a secret and checked without it, or with another one, is a mismatch (`false`), since the stored value cannot say a secret was used. The associated data is written into the PHC string as `data=`, so `verify` reads it from there. Inside the module the secret is copied, used and wiped like the password.

### Deriving a key

`deriveKey(password, { salt, length, ...options })` returns the raw argon2 output, a `Uint8Array` of `length` bytes (4 to 1024), instead of a PHC string: for an encryption key, say. `salt` (8 to 1024 bytes) and `length` are required, since deriving the same key again needs both; the other options are `hash`'s, with the same defaults. The RFC 9106 §5 test vectors pass through it for all three variants. The returned bytes are the caller's to wipe.

### Errors

`hash` and `verify` throw `Argon2Error`, whose `code` is one of:

| `code`               | Meaning                                                                                                                                                         |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `invalid-parameters` | An argument is the wrong type or out of range.                                                                                                                  |
| `malformed-hash`     | The stored value is not a PHC string with a salt and a digest.                                                                                                  |
| `unsupported-hash`   | The stored value is a PHC string, but not an argon2 hash that will be verified: an unknown algorithm or version, invalid parameters, or costs above the limits. |
| `internal`           | The computation failed — in practice, the memory cost could not be allocated. The original error is the `cause`.                                                |

A wrong password is not an error: `verify` returns `false`.

### Limits on verification

The costs of a verification come from the stored hash, and a stored hash may be corrupt or written by an attacker. `verify` therefore refuses, with `unsupported-hash` and before reserving any memory, a hash that asks for more than:

| Option             | Default          |
| ------------------ | ---------------- |
| `maxMemoryKiB`     | 131072 (128 MiB) |
| `maxIterations`    | 10               |
| `maxParallelism`   | 8                |
| `maxPasswordBytes` | 4096             |

Each default is twice the largest value in any profile below. Raise a limit if you store hashes above it; lower them to what you actually write. `verifyPassword` takes the same limits as an optional second argument, `verifyPassword({ hash, password }, { maxIterations: 20 })`, and returns `false` for a hash above them.

### Password length

Every function refuses a password longer than 4096 UTF-8 bytes before copying it into the module, whose memory never shrinks: `hash` and `verify` throw `invalid-parameters`, `hashPassword` rejects with it, and `verifyPassword` returns `false`. `hash` and `verify` take a `maxPasswordBytes` option for longer passwords.

### Strings with a lone surrogate

A `string` password is hashed as its UTF-8 bytes. A string that is not well-formed UTF-16 (one holding a lone surrogate, such as `"\uD800"`) has no UTF-8 form: `TextEncoder` would replace each lone surrogate with U+FFFD, so every such string would hash like the others that differ only in their lone surrogates. Every function refuses one instead, the same way as an overlong password: `hash`, `verify` and `deriveKey` throw `invalid-parameters`, `hashPassword` rejects with it, and `verifyPassword` returns `false`. Passwords from HTML forms are always well-formed. To hash a string's bytes exactly as some other encoder produced them, pass a `Uint8Array`.

### Tested against Node's argon2

`tests/properties.test.ts` checks the package against Node's own `crypto.argon2Sync` over the parameter space (every variant, small memory and iteration costs, 1 to 4 lanes, 10 to 64-byte digests, 8 to 48-byte salts, secrets and associated data), along with properties of `verify`: it matches exactly the bytes that were hashed, fails after any one byte of a salt or digest changes, never throws anything but an `Argon2Error`, and refuses every cost above its limits.

## Parameters

The defaults are OWASP's second recommended argon2id option, for memory-constrained environments: **19 MiB, 2 iterations, 1 degree of parallelism**.

| Profile | `memoryKiB` | `iterations` | `parallelism` | Source                              |
| ------- | ----------- | ------------ | ------------- | ----------------------------------- |
| Default | 19456       | 2            | 1             | OWASP, second option                |
| Server  | 65536       | 3            | 4             | RFC 9106, second recommended option |

OWASP's other argon2id options trade memory for iterations, down to 7 MiB at 5 iterations. Time per hash scales with memory × iterations, and the lanes run one after another, so `parallelism` adds no speed. [benchmarks.md](benchmarks.md) times both profiles and OWASP's others against hash-wasm, Node's `argon2Sync` and Web Crypto Argon2id, `@node-rs/argon2` and the node-gyp `argon2`, under Node and inside `workerd`. On one 4-CPU x86-64 machine, a default-profile hash took about 23 ms under Node and 28 ms in `workerd`, against 19 ms for Node's `argon2Sync` and the node-gyp `argon2` and 10 ms for `@node-rs/argon2`; at the server profile the native implementations, which run lanes on threads, were 3 to 10 times faster. All of it is CPU time: a Worker has a CPU-time limit per request, so measure on your own plan before choosing the server profile there.

Salts are 16 random bytes from `crypto.getRandomValues` (the crate is built without `rand_core`, so the target needs no `getrandom` syscall surface).

Cost parameters are encoded into every PHC string, and verification reads them from the stored hash rather than from the module's constants, so raising them does not invalidate existing hashes.

## On Cloudflare Workers

The wasm is compiled while the module is being evaluated. Workers allows that only when the Worker's compatibility date is **2025-06-01 or later**, or the `allow_eval_during_startup` compatibility flag is set. The test suite runs the built package inside `workerd` and pins what happens:

| Compatibility date and flags                   | Result                                                                                                |
| ---------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| 2025-06-01                                     | Works: hashing and verifying inside a `fetch` handler.                                                |
| 2025-05-31                                     | The Worker fails during startup: `WebAssembly.Module(): Wasm code generation disallowed by embedder`. |
| 2025-05-31 with `allow_eval_during_startup`    | Works.                                                                                                |
| 2025-06-01 with `disallow_eval_during_startup` | Fails during startup, as above.                                                                       |

Compiling inside a request is forbidden at every date, which is why this package never compiles lazily.

## Memory and concurrency

- **Secrets.** Nothing derived from the password outlives a call in the module's memory. The copies of the password and the salt are overwritten with zeros before they are released, and so is the encoded copy of a `string` password. The module's allocator zeroes every allocation it frees, which covers argon2's working memory (its first blocks are enough to recompute a digest without the password, and the crate does not wipe them itself); the crate's `zeroize` feature wipes H0 and the Blake2b hasher's buffer; and each entry point overwrites the 64 KiB of stack below it, where those functions' frames were, before returning. `tests/wipe.test.ts` checks memory after every entry point for the password, H0 and argon2's blocks. A JavaScript `string` cannot be wiped, so a caller who needs that passes a `Uint8Array` to `hash` / `verify` and wipes it afterwards.
- **Footprint.** WebAssembly memory cannot shrink, so the module's memory grows to fit the largest memory cost used: about 19 MiB at the defaults, 64 MiB at the server profile. To keep one large hash (a legacy or hostile stored value near `verify`'s 128 MiB limit, say) from pinning that much of an isolate's budget, a call that leaves the memory larger than the high-water mark gives it back: the instance is dropped, its memory wiped, and the next call runs on a fresh, small instance. The mark defaults to 38912 KiB, twice the default profile, so the default profile never releases; `setMemoryHighWaterMark(kib)` moves it (`Infinity` turns it off, `undefined` restores the default), and `release()` gives the memory back at once. The check runs after the result is copied out, so it never changes a result. The cost falls on the next call: on Node 26 (x86-64), re-instantiating the compiled module and wiping a fresh instance's memory adds about 0.6 ms, against about 80 ms for the 64 MiB hash that triggered it.
- **A failed allocation.** The crate is built with `panic = "abort"`, so a memory cost the runtime cannot provide traps. The trapped instance is never used again: it is dropped and wiped, the call fails with `internal`, and later calls run on a fresh instance of the same compiled module. If that fresh instance cannot be created, there is no instance at all — each later call tries to create one before doing anything else, and fails with `internal` until it can.
- **Concurrency.** Each call runs to completion on the calling thread and copies its result out before returning, so two requests in one isolate can never interleave inside the module. Nothing is spawned.

## The boundary

The wrapper talks to the module through [wasm-bindgen](https://wasm-bindgen.github.io/wasm-bindgen/) glue (`--target web`), not a hand-written C ABI. The build runs the `wasm-bindgen` CLI at exactly the version of the `wasm-bindgen` crate in `Cargo.lock` (installing it under `target/` the first time), so the two never disagree. The package compiles the embedded bytes once at module scope and hands the compiled module to the glue's `initSync({ module })`; instantiating a compiled module is allowed inside a request, which is how a trapped instance is replaced.

The module imports only these, both from the glue, and `tests/argon2.test.ts` fails if another appears (a new import usually means the Rust side reached for a JavaScript or platform API):

| Import                                                 | What it is                                                     |
| ------------------------------------------------------ | -------------------------------------------------------------- |
| `./argon2_bg.js` `__wbindgen_init_externref_table`     | Sets up the table wasm-bindgen keeps JavaScript values in.     |
| `./argon2_bg.js` `__wbindgen_generic_0000000000000001` | Turns a refusal (a `Refusal` enum value) into a thrown number. |

The module is internal: 0.3.0 removed the `wasmModule` export and the C ABI it documented. Use `hash`, `verify`, `hashPassword` and `verifyPassword`.

## `verifyPassword` returns `false` for a bad stored value

`verifyPassword` returns `false` for a malformed or foreign stored value (a legacy `pbkdf2-sha256$…` hash, say), a stored hash above its limits and a password over 4096 bytes, so one bad or hostile row fails verification instead of failing the request. It rejects only for invalid options and, with `internal`, when the computation itself fails. That is deliberate, but it means a call with the wrong argument shape also returns `false` silently, which looks identical to a wrong password. It takes a single object — `verifyPassword({ hash, password })` — not positional arguments.
