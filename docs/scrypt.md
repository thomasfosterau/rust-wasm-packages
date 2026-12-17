# `@thomasfosterau/scrypt`

Design notes for the scrypt package. For installation and usage, see its [README](../packages/scrypt/README.md).

## Why this exists

`node:crypto`'s `scrypt` is native code that workerd does not provide, and the pure-JS implementations take several times longer per hash than a request's CPU budget comfortably allows. Better Auth hashes passwords with scrypt by default, so an app moving to Workers needs one that runs there and agrees with Node byte for byte. The package is the RustCrypto [`scrypt`](https://crates.io/crates/scrypt) crate compiled to `wasm32-unknown-unknown`, in the same shape as [`@thomasfosterau/argon2`](argon2.md) and under the same three platform constraints ([ARCHITECTURE.md](ARCHITECTURE.md)): the computation is synchronous, the wasm is instantiated once at module scope, and the bytes are embedded as a base64 constant.

## Functions

| Function                          | Returns                                                     |
| --------------------------------- | ----------------------------------------------------------- |
| `scrypt(password, salt, opts)`    | The raw derived key, a `Uint8Array`, as `scryptSync` would. |
| `hash(password, opts?)`           | A PHC string, `$scrypt$ln=…,r=…,p=…$<salt>$<hash>`.         |
| `verify(password, stored, opts?)` | `true` or `false`; throws `ScryptError` if it cannot check. |
| `setMemoryHighWaterMark(kib)`     | See [Memory and concurrency](#memory-and-concurrency).      |
| `release()`                       | Gives the module's memory back now.                         |

All of them are synchronous. Passwords and salts are a `string` (hashed as UTF-8) or a `Uint8Array`.

### `scrypt`

`scrypt(password, salt, { N, r, p, length })` takes `node:crypto`'s option names and returns the same bytes as `scryptSync(password, salt, length, { N, r, p })`. `N` must be a power of two from 2 to 2^31, and `length` from 1 to 1024 bytes; the salt may be empty, up to 1024 bytes. The RFC 7914 §12 test vectors pass, including the 1 GiB one, and `tests/properties.test.ts` checks agreement with `scryptSync` over random passwords, salts and small costs. The returned bytes are the caller's to wipe.

### `hash` and `verify`

`hash` writes the PHC format passlib and the `scrypt` crate use, with the cost as `ln` (log₂ N):

| Option             | Default | Allowed                                 |
| ------------------ | ------- | --------------------------------------- |
| `ln`               | 14      | 1 to 31                                 |
| `r`                | 8       | 1 to 2^30 − 1, with `p`, under 4 GiB    |
| `p`                | 5       | 1 to 2^30 − 1                           |
| `length`           | 32      | 10 to 64 bytes                          |
| `salt`             | random  | 8 to 48 bytes                           |
| `saltLength`       | 16      | 8 to 48, for a random salt              |
| `maxPasswordBytes` | 4096    | the longest password accepted, in bytes |

`verify` reads the costs from the stored hash, so hashes written with other costs keep verifying. passlib's own test vector verifies.

### Errors

`hash`, `verify` and `scrypt` throw `ScryptError`, whose `code` is one of:

| `code`               | Meaning                                                                                                                      |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `invalid-parameters` | An argument is the wrong type or out of range.                                                                               |
| `malformed-hash`     | The stored value is not a PHC string with a salt and a digest.                                                               |
| `unsupported-hash`   | The stored value is a PHC string, but not a scrypt hash that will be verified: another algorithm, or costs above the limits. |
| `internal`           | The computation failed — in practice, the memory could not be allocated. The original error is the `cause`.                  |

A wrong password is not an error: `verify` returns `false`.

### Limits on verification

A stored hash may be corrupt or written by an attacker, and scrypt's memory is 128 · r · (N + p) bytes. `verify` refuses, with `unsupported-hash` and before reserving any memory, a hash that asks for more than:

| Option             | Default          |
| ------------------ | ---------------- |
| `maxMemoryKiB`     | 262144 (256 MiB) |
| `maxLn`            | 20               |
| `maxR`             | 32               |
| `maxP`             | 16               |
| `maxPasswordBytes` | 4096             |

The memory limit covers every OWASP row and Better Auth's profile with room to spare; it is above what a Worker can allocate (below), so lower it there to what you write.

### Strings with a lone surrogate

As in argon2, a `string` holding a lone surrogate has no UTF-8 form, so every function refuses it with `invalid-parameters` rather than hashing `TextEncoder`'s replacement characters. Pass a `Uint8Array` to hash some other encoder's bytes.

## Parameters

The defaults are OWASP's scrypt row for **16 MiB: N = 2^14, r = 8, p = 5**. The issue asked for N = 2^17 (128 MiB, OWASP's first row), but a Worker has [128 MB of memory per isolate](https://developers.cloudflare.com/workers/platform/limits/#memory), JavaScript heap included, so a 128 MiB hash cannot run there at all. Every OWASP row costs about the same CPU; the smaller-memory rows make up with more passes.

| Profile     | `ln` | `r` | `p` | Memory  | Source      | Time per hash in workerd      |
| ----------- | ---- | --- | --- | ------- | ----------- | ----------------------------- |
| Default     | 14   | 8   | 5   | 16 MiB  | OWASP       | about 270 ms                  |
| Better Auth | 14   | 16  | 1   | 32 MiB  | Better Auth | about 110 ms                  |
|             | 15   | 8   | 3   | 32 MiB  | OWASP       | about 330 ms                  |
|             | 16   | 8   | 2   | 64 MiB  | OWASP       | about 480 ms                  |
|             | 17   | 8   | 1   | 128 MiB | OWASP       | about 510 ms (not on Workers) |

The times were measured inside a local `workerd` (which does not enforce the isolate limit) on one 4-vCPU x86-64 development machine, and are all CPU time. Against native `scryptSync` on Node 26 on the same machine the wasm is about 1.7× slower: 232 ms against 130 ms at the default, 95 ms against 59 ms for Better Auth's. A Worker has a CPU-time limit per request, so measure on your own plan.

Salts are 16 random bytes from `crypto.getRandomValues`.

## Better Auth

Better Auth stores `<salt>:<key>`: a 16-byte salt as hex, used as a string, and a 64-byte key from scrypt with N = 16384, r = 16, p = 1 over the NFKC-normalised password. `scrypt` reproduces it, and `tests/scrypt.test.ts` pins one stored value:

```ts
import { scrypt } from "@thomasfosterau/scrypt";

const key = (password: string, salt: string) =>
  scrypt(password.normalize("NFKC"), salt, { N: 16384, r: 16, p: 1, length: 64 });
```

Hex-encode `key` for the stored value, and compare in constant time when verifying. Existing Better Auth hashes keep working.

## On Cloudflare Workers

The wasm is compiled while the module is being evaluated, which Workers allows only from compatibility date **2025-06-01**, or with the `allow_eval_during_startup` flag. `tests/workerd.test.ts` runs the built package inside `workerd` and pins the same matrix as argon2's:

| Compatibility date and flags                   | Result                           |
| ---------------------------------------------- | -------------------------------- |
| 2025-06-01                                     | Works inside a `fetch` handler.  |
| 2025-05-31                                     | The Worker fails during startup. |
| 2025-05-31 with `allow_eval_during_startup`    | Works.                           |
| 2025-06-01 with `disallow_eval_during_startup` | Fails during startup.            |

It also checks that a hash too large to allocate fails with `internal` and that the next request works.

## Memory and concurrency

- **Secrets.** The copies of the password and salt are overwritten with zeros before they are released. The module's allocator zeroes every allocation it frees, which covers scrypt's working memory (its first block, PBKDF2 of the password, is enough to finish the computation without the password), and each entry point overwrites the 64 KiB of stack below it before returning. `tests/wipe.test.ts` checks memory after every entry point. A JavaScript `string` cannot be wiped; pass a `Uint8Array` and wipe it afterwards if that matters.
- **Footprint.** WebAssembly memory cannot shrink, so a call that leaves it larger than the high-water mark drops the instance, wipes its memory, and runs the next call on a fresh one. The mark defaults to 65536 KiB, four times the default profile, so neither it nor Better Auth's 32 MiB profile releases. `setMemoryHighWaterMark(kib)` moves it (`Infinity` turns it off, `undefined` restores the default), and `release()` gives the memory back at once.
- **A failed allocation.** With `panic = "abort"`, a cost the runtime cannot provide traps. The trapped instance is dropped and wiped, the call fails with `internal`, and later calls run on a fresh instance.
- **Concurrency.** Each call runs to completion on the calling thread. `p` is computed sequentially; nothing is spawned.

## The boundary

As in argon2, the wrapper talks to the module through wasm-bindgen glue (`--target web`), built by the `wasm-bindgen` CLI at the crate's exact version in `Cargo.lock`. The module imports only `__wbindgen_init_externref_table` and the function that turns a refusal into a thrown number, both from `./scrypt_bg.js`, and `tests/module.test.ts` fails if another appears.
