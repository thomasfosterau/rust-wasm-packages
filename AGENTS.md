# Agent Instructions

## Repository Workflow

This repository is managed by [Vite+](https://viteplus.dev): a pnpm monorepo of Rust-crates-as-npm-packages, with all tooling configured in `vite.config.ts`.

- `vp install` — install dependencies (delegates to pnpm)
- `vp run -r build` — `cargo build` → `src/wasm.generated.ts` → `dist/`
- `vp check` — format (Oxfmt), lint (Oxlint), and type-check (tsgolint); `--fix` to autofix
- `vp run -r test` — run every package's Vitest suite

- `vp run -r check:rust` — `cargo fmt --check` and Clippy with warnings denied
- `vp run ci` — all of the above in order (build → check → Rust lints → test with coverage → `pnpm audit`); the one command CI runs

**You need a Rust toolchain (rustup)**, or nothing works. `rust-toolchain.toml` names the `wasm32-unknown-unknown` target, so rustup installs it the first time cargo runs here.

**Build before checking or testing on a clean checkout.** Nothing type-checks until `build:wasm` has emitted `src/wasm.generated.ts` — it is gitignored. Every other task depends on `build:wasm`, and the `ci` task orders the steps build → check → test.

Use `./node_modules/.bin/vp` if the global `vp` CLI is not installed.

## The three constraints that shape every package here

These are not style preferences — each one is a platform requirement that local tests will happily pass while production breaks.

1. **The wasm is embedded as a base64 string constant, never imported as an asset.** An asset import needs a bundler-specific suffix (`?url` / `?inline` for Vite, `?module` / `?init` for the Cloudflare rolldown plugin), so one source can't serve both a Vitest module runner and a deployed Worker bundle. A string constant is plain JavaScript with no resolution behaviour to get wrong. Do not "improve" this into an asset import.

2. **Instantiate the wasm at module scope, never lazily per call.** Workers permits synchronous `WebAssembly.Module` construction during startup (from compatibility date 2025-06-01, or with `allow_eval_during_startup`) and forbids it inside a request. A lazy per-call path passes every test that runs under Node and fails on the platform; `packages/argon2/tests/workerd.test.ts` runs the built package in the real `workerd` runtime to catch that.

3. **The computation stays synchronous.** workerd has no async task pool and refuses to spawn a `Worker`. Exported functions may return `Promise`s to fit caller contracts, but must not depend on real asynchrony underneath.

## The generated artifact is never committed

`src/wasm.generated.ts` is gitignored and rebuilt from `src/lib.rs` on demand, so it cannot drift from the Rust source. That is the trade for not committing a binary. If you find yourself wanting to commit it, fix the build instead.

`build:wasm` is deliberately **uncached** (`cache: false`): cargo does its own incremental caching, and a stale cache hit here would be silently wrong.

## Adding a package

Mirror `packages/argon2`: a `Cargo.toml` (with `publish = false`, since the crate goes to npm, not crates.io, and argon2's `[lints]` table), `src/lib.rs`, `scripts/build-wasm.ts`, a `vite.config.ts` declaring the `build:wasm` → `build`/`test` task chain and `check:rust`, and a `package.json` whose `files` ships `dist`, `CHANGELOG.md` and the Rust source. Add it to the CI cargo cache key's path list, to the root `release:pack` task's `dependsOn` and to `docs/RELEASING.md`, and give it a cargo entry in `.github/dependabot.yml`.

## CI

`.github/workflows/ci.yml` is the only CI workflow. It runs `vp run ci` on Node's LTS line, and `vp run ci:node` (build and tests, which are what depend on Node) on the current line, so format, lint and type checks run once. A new gate belongs in the `ci` task in the root `vite.config.ts` (or in a package task it runs), not in a workflow step, so that local and CI stay the same thing. Each line is its own job (`node lts` and `node latest`); a final `ci` job needs both and is the one check a ruleset requires.

## Releasing

Changesets + npm Trusted Publishing (OIDC). Every user-visible change ships with a changeset (`vp run changeset`). See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/RELEASING.md](docs/RELEASING.md).

The published `dist/` embeds the compiled wasm, so a release built without a Rust toolchain would ship a broken package. Sanity check: `dist/index.js` should be ~100 kB, not ~5 kB.

## History

`packages/argon2` was extracted from `thomasfosterau/website` with `git subtree split`, so its pre-extraction history is intact.

## Git hooks

- **`VP_GIT_HOOKS=0` is the recommended way to skip Git hooks.** Use it only when a hook fails for a reason unrelated to the changes being made or committed, such as a sandbox or tooling failure. If a hook fails because of those changes, fix the changes and rerun the hook instead of skipping it.

## Tests

Follow the shared [testing policy](https://github.com/thomasfosterau/create/blob/trunk/docs/testing.md): lints and type checks first; unit tests only for what they can't check, and never trivial; integration tests with mocked collaborators before end-to-end tests. Say in the PR which level a new test belongs to.

## Pull requests

- **Write the PR body with the `pr` skill** from Matt Pocock's skills (`mattpocock-skills:pr`), filling in the repository's pull request template where there is one.
- **Size PRs by judgment, not rules.** Fewer PRs are better: each one costs a CI run and can conflict with others, so don't slice a change into many small PRs. But don't hold back work that's ready to merge while a small remaining piece is finished: open it, and follow up. Keep each PR reviewable. An issue or a thread can take one PR or several, and one PR can cover several issues; do what makes sense.
- **Resolve merge conflicts before you hand a PR over.** Rebase onto `origin/trunk` and push; a PR that conflicts with `trunk` isn't finished.
- **Mark the PR ready for review before CI runs.** As soon as the initial implementation is pushed, undraft the PR — do not wait for CI to finish, for reviews, or for the owner to do it.
- **Watch the PR through to merge.** Monitor CI runs and review activity without being prompted. Fix CI failures, resolve merge conflicts, and address review findings yourself. The task is not done until the PR is merged or explicitly closed; do not stop at "opened a draft and waited."
- **Identify yourself as an agent.** End every PR body and issue you open with a footer line: `— Opened by <agent name> (AI agent)`.
