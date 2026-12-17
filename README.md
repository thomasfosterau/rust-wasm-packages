# rust-wasm-packages

Good, useful Rust crates made available to JavaScript via WebAssembly — built for edge runtimes (Cloudflare Workers, Deno, browsers) where native bindings can't go and other WebAssembly builds won't load ([benchmarks](https://github.com/thomasfosterau/rust-wasm-packages/blob/trunk/docs/benchmarks.md)).

| Package                                                                                                     | Description                                                                                   |
| ----------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| [`@thomasfosterau/argon2`](https://github.com/thomasfosterau/rust-wasm-packages/tree/trunk/packages/argon2) | argon2id password hashing — synchronous, dependency-free, workerd-compatible.                 |
| [`@thomasfosterau/scrypt`](https://github.com/thomasfosterau/rust-wasm-packages/tree/trunk/packages/scrypt) | scrypt key derivation and password hashing — `node:crypto`-compatible, workerd-compatible.    |
| [`@thomasfosterau/bcrypt`](https://github.com/thomasfosterau/rust-wasm-packages/tree/trunk/packages/bcrypt) | bcrypt verification for importing users from older systems — verify only, workerd-compatible. |

Each package embeds its compiled wasm, so consumers need no Rust toolchain and no bundler-specific asset handling.

```sh
npm install @thomasfosterau/argon2
```

```ts
import { hashPassword, verifyPassword } from "@thomasfosterau/argon2";

const hash = await hashPassword("correct horse battery staple");
await verifyPassword({ hash, password: "correct horse battery staple" }); // true
```

## Documentation

- [Architecture](https://github.com/thomasfosterau/rust-wasm-packages/blob/trunk/docs/ARCHITECTURE.md) — the shape of a package and the platform constraints behind it.
- [Contributing](https://github.com/thomasfosterau/rust-wasm-packages/blob/trunk/CONTRIBUTING.md) — setup, and the build → check → test loop.
- [Benchmarks](https://github.com/thomasfosterau/rust-wasm-packages/blob/trunk/docs/benchmarks.md) — `@thomasfosterau/argon2` against the other argon2 implementations, under Node and in `workerd`; `vp run bench` regenerates it.
- [Releasing](https://github.com/thomasfosterau/rust-wasm-packages/blob/trunk/docs/RELEASING.md) — Changesets and npm Trusted Publishing.

## License

[MIT](https://github.com/thomasfosterau/rust-wasm-packages/blob/trunk/LICENSE)
