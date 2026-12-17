---
"@thomasfosterau/argon2": minor
---

**Breaking:** the wrapper now talks to the wasm through wasm-bindgen glue instead of a hand-written C ABI, and the `wasmModule` export is removed along with the ABI it exposed (`alloc`, `dealloc`, `last_ptr`, `hash_with`, `verify_with`). `hash`, `verify`, `hashPassword` and `verifyPassword` are unchanged. The wasm is still embedded, compiled once at module scope and run synchronously, so the package keeps working on Workers; a trapped instance is still wiped and replaced.
