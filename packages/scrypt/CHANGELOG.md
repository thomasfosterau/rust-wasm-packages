# @thomasfosterau/scrypt

## 0.1.1

### Patch Changes

- f74f7af: Ship the compiled package: 0.1.0 was published without `dist/`, so it can't be imported.

## 0.1.0

### Minor Changes

- caf520a: First release: scrypt for Workers, Deno, browsers and Node, from the RustCrypto `scrypt` crate compiled to WebAssembly.

  - `scrypt(password, salt, { N, r, p, length })` derives raw bytes, the same bytes `node:crypto.scryptSync` gives.
  - `hash(password, options?)` writes a `$scrypt$ln=…,r=…,p=…$<salt>$<hash>` PHC string, at OWASP's 16 MiB row (`N = 2^14`, `r = 8`, `p = 5`) unless told otherwise.
  - `verify(password, stored, limits?)` returns `true` or `false`, and throws a `ScryptError` (`malformed-hash`, `unsupported-hash`, `invalid-parameters`, `internal`) for a stored value it cannot check. A stored hash above the memory, `N`, `r` or `p` limits is refused before any memory is reserved.
  - `setMemoryHighWaterMark` and `release` give grown module memory back, as in `@thomasfosterau/argon2`.
