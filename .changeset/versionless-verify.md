---
"@thomasfosterau/argon2": patch
---

`verifyPassword` (and the wasm `verify` export) now read a stored hash with no `v=` field as argon2 version 16, as the encoding means and as `verify` already did. Such a hash used to be recomputed at version 19, so the correct password was rejected.
