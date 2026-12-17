---
"@thomasfosterau/argon2": minor
---

`hash` takes argon2's secret key (`secret`, a pepper that is never written into the PHC string) and associated data (`associatedData`, written as `data=`), and `verify` takes the `secret` again. New `deriveKey(password, { salt, length, ...options })` returns the raw argon2 output for key derivation. The RFC 9106 test vectors pass, and the output matches Node's `crypto.argon2Sync`.
