# Contributing

This is a pnpm monorepo managed by [Vite+](https://viteplus.dev) (the `vp` CLI). Each package is a Rust crate compiled to WebAssembly with a thin TypeScript wrapper — see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the shape of a package and the platform constraints behind it.

## Setup

You need a Rust toolchain installed with rustup and `vp`, which installs the Node.js in `.node-version` (within `engines` in `package.json`) and the pnpm in `packageManager` (or use `./node_modules/.bin/vp` after a `pnpm install`):

```sh
vp install
```

`rust-toolchain.toml` names the `wasm32-unknown-unknown` target, so rustup installs it the first time cargo runs here.

`packageManager` pins pnpm with the SHA-512 of its `pnpm` npm tarball, and Vite+ fails on a mismatch. From pnpm 12 the executable is in the `@pnpm/exe.*` platform package, which the pin does not cover: Vite+ checks that against the registry's `dist.integrity`. After changing the version, print the new pin with `vp pm view pnpm@<v> dist.integrity | cut -d- -f2 | base64 -d | od -An -v -tx1 | tr -d ' \n'` and write it as `pnpm@<v>+sha512.<hex>`.

Every external version lives in the `pnpm-workspace.yaml` catalog (`catalogMode: strict`); `package.json` files name only `catalog:`. After editing the catalog, run `vp install` and commit `pnpm-lock.yaml`. Dependabot opens `vite-plus` in a PR of its own; on that PR, by hand, re-run `vp migrate` (it moves the `vite` alias), set `@vitest/coverage-istanbul` to the vitest `vite-plus` bundles, and move the devcontainer image tag.

## The loop

One command runs everything CI runs, in order, and stops at the first failure:

```sh
vp run ci
```

CI runs exactly that on Node's LTS line, and `vp run ci:node` (build and tests) on the current line. The steps it is made of, for running one at a time:

```sh
vp run -r build   # cargo build -> src/wasm.generated.ts -> dist/
vp check          # format (Oxfmt), lint (Oxlint), type-check (tsgolint); --fix to autofix
vp run -r check:rust  # cargo fmt --check and Clippy with warnings denied
vp run -r test    # every package's Vitest suite, against the real compiled wasm
pnpm audit --audit-level high  # known high-severity advisories (network)
```

`vp run bench` compares the argon2 implementations and rewrites [docs/benchmarks.md](docs/benchmarks.md) (the private `bench/` package). It is not part of `ci`; run it on a quiet machine before committing a new table.

Build first on a clean checkout: `src/wasm.generated.ts` is generated, never committed, and nothing type-checks until `build:wasm` has emitted it.

## Pull requests

- Branch from `trunk` and keep `vp check` clean. Lint rules are not disabled inline; a rule that truly cannot apply gets a scoped override in `vite.config.ts` with its reason.
- Every user-visible change ships with a changeset: `vp run changeset`. While a package is `0.x`, a breaking change is a `minor` bump.
- Adding a package: mirror `packages/argon2`, as described in [AGENTS.md](AGENTS.md#adding-a-package).

Releases are automated from the changesets on `trunk` — see [docs/RELEASING.md](docs/RELEASING.md).
