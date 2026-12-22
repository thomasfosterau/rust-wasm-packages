# @thomasfosterau/bcrypt

## 0.1.1

### Patch Changes

- f74f7af: Ship the compiled package: 0.1.0 was published without `dist/`, so it can't be imported.

## 0.1.0

### Minor Changes

- 9694b80: First release: bcrypt verification for Workers, Deno, browsers and Node, so applications can accept passwords imported from older systems and rehash them on the next sign-in.

  - `verify(password, stored, { maxCost? })` checks a password against a `$2a$`, `$2b$` or `$2y$` hash and returns `true` or `false`. It throws a `BcryptError` (`malformed-hash`, `unsupported-hash`, `invalid-parameters`, `internal`) for a stored value it cannot check, and refuses a cost above `maxCost` (14 by default) before doing any work.
  - `isBcryptHash(value)` says whether a stored value is one `verify` accepts, without computing anything.
  - Only the first 72 bytes of a password count, as in every bcrypt. No hashing function is offered.
