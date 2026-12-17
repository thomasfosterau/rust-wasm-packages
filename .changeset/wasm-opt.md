---
"@thomasfosterau/argon2": patch
---

The embedded wasm is now passed through `wasm-opt -O3`, which makes it about 10% smaller (76 KB to 68 KB) with the same output and the same per-hash time.
