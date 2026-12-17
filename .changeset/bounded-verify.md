---
"@thomasfosterau/argon2": minor
---

`verifyPassword` now caps what a stored hash can make it spend, with the same limits as `verify` (128 MiB, 10 iterations, 8 lanes by default), and returns `false` for a hash above them instead of computing it. Pass a second argument to raise them: `verifyPassword({ hash, password }, { maxIterations: 20 })`.

Every function now refuses a password over 4096 UTF-8 bytes before it reaches the module, whose memory never shrinks: `hash` and `verify` throw `invalid-parameters`, `hashPassword` rejects with it, and `verifyPassword` returns `false`. `hash` and `verify` take a `maxPasswordBytes` option for longer passwords.
