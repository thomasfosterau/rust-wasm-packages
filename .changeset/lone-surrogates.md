---
"@thomasfosterau/argon2": minor
---

A password string holding a lone surrogate is refused (`invalid-parameters`; `verifyPassword` returns `false`) instead of being hashed with each lone surrogate replaced by U+FFFD, which made such strings verify against each other's hashes. Pass a `Uint8Array` to hash exact bytes.
