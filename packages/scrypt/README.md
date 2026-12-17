# @thomasfosterau/scrypt

scrypt key derivation and password hashing that works on **Cloudflare Workers**, Deno, browsers and Node: the RustCrypto [`scrypt`](https://crates.io/crates/scrypt) crate compiled to WebAssembly, wrapped in a small TypeScript API. Web Crypto has no scrypt, and this needs no `nodejs_compat`. Synchronous underneath, no dependencies.

```sh
npm install @thomasfosterau/scrypt
```

```ts
import { hash, scrypt, verify } from "@thomasfosterau/scrypt";

const stored = hash("correct horse battery staple");
// "$scrypt$ln=14,r=8,p=5$<salt>$<hash>"

verify("correct horse battery staple", stored); // true
verify("hunter2", stored); // false; throws a ScryptError for a stored value it cannot check

// Raw scrypt: the same bytes as node:crypto.scryptSync(password, salt, 64, { N, r, p }).
const key = scrypt("password", salt, { N: 16_384, r: 16, p: 1, length: 64 });
```

`verify` refuses a stored hash that asks for more than its limits (256 MiB, `N = 2^20`, `r = 32`, `p = 16` unless told otherwise) before reserving any memory.

On Cloudflare Workers this needs a compatibility date of 2025-06-01 or later, or the `allow_eval_during_startup` flag.

## Documentation

- [Reference and design notes](https://github.com/thomasfosterau/rust-wasm-packages/blob/trunk/docs/scrypt.md): every option and error code, the cost profiles and their timings, limits on verification, and Better Auth's hashes.
- [Architecture](https://github.com/thomasfosterau/rust-wasm-packages/blob/trunk/docs/ARCHITECTURE.md): how the wasm is embedded and why.
- [Contributing](https://github.com/thomasfosterau/rust-wasm-packages/blob/trunk/CONTRIBUTING.md)

## License

[MIT](https://github.com/thomasfosterau/rust-wasm-packages/blob/trunk/packages/scrypt/LICENSE)
