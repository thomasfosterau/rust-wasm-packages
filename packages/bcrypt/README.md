# @thomasfosterau/bcrypt

bcrypt **verification** that works on **Cloudflare Workers**, Deno, browsers and Node, for accepting passwords imported from older systems and rehashing them with something better on the user's next sign-in. The `bcrypt` crate's bcrypt compiled to WebAssembly, wrapped in a small TypeScript API. Synchronous, no dependencies. It does not write bcrypt hashes.

```sh
npm install @thomasfosterau/bcrypt
```

```ts
import { isBcryptHash, verify } from "@thomasfosterau/bcrypt";
import { hash } from "@thomasfosterau/argon2";

if (isBcryptHash(user.passwordHash) && verify(password, user.passwordHash)) {
  await saveHash(user, hash(password)); // the bcrypt hash is gone from here on
}
```

`verify` accepts `$2a$`, `$2b$` and `$2y$` hashes, returns `false` for a wrong password, and throws a `BcryptError` for a stored value it cannot check. It refuses a cost above `maxCost` (14 unless told otherwise) before doing any work. Only the first 72 bytes of a password count, as in every bcrypt.

On Cloudflare Workers this needs a compatibility date of 2025-06-01 or later, or the `allow_eval_during_startup` flag.

## Documentation

- [Reference and design notes](https://github.com/thomasfosterau/rust-wasm-packages/blob/trunk/docs/bcrypt.md): errors, limits, the 72-byte rule, which hashes verify, and timings.
- [Architecture](https://github.com/thomasfosterau/rust-wasm-packages/blob/trunk/docs/ARCHITECTURE.md): how the wasm is embedded and why.
- [Contributing](https://github.com/thomasfosterau/rust-wasm-packages/blob/trunk/CONTRIBUTING.md)

## License

[MIT](https://github.com/thomasfosterau/rust-wasm-packages/blob/trunk/packages/bcrypt/LICENSE)
