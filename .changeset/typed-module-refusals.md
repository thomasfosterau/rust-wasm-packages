---
"@thomasfosterau/argon2": patch
---

`hash` and `hashPassword` now fail with a typed `Argon2Error` (`invalid-parameters`, or `internal` for a failed allocation) when the module refuses to hash, instead of `internal` wrapping a plain `Error`, and an exception that is not a WebAssembly trap no longer retires the instance.
