# Releasing

Releases are automated with [Changesets](https://github.com/changesets/changesets)
and the **Release** GitHub workflow (`.github/workflows/release.yml`). These
packages are published from this monorepo:

- `@thomasfosterau/argon2` (`packages/argon2`)
- `@thomasfosterau/scrypt` (`packages/scrypt`)
- `@thomasfosterau/bcrypt` (`packages/bcrypt`)

## One-time repository setup (required)

Publishing uses **npm [Trusted Publishing](https://docs.npmjs.com/trusted-publishers/)
via OIDC** — no long-lived `NPM_TOKEN`. The publish job holds
`id-token: write` and pnpm does the exchange itself; these need configuring
outside the repo:

1. **Allow the Action to open the release PR.**
   _Settings → Actions → General → Workflow permissions →_ enable
   **"Allow GitHub Actions to create and approve pull requests."**
   Without this, the workflow runs `changeset version` and pushes the
   `changeset-release/trunk` branch successfully, but fails at the final step
   with `GitHub Actions is not permitted to create or approve pull requests`,
   so no version PR is opened.

2. **Configure a trusted publisher for each package on npmjs.com.**
   On each package (`@thomasfosterau/argon2`, `@thomasfosterau/scrypt`, `@thomasfosterau/bcrypt`), go to _Settings → Trusted Publisher_ and add a
   GitHub Actions publisher:
   - Organization or user: `thomasfosterau`
   - Repository: `rust-wasm-packages`
   - Workflow filename: `release.yml`
   - Environment: `release` (the publish job's GitHub environment; see 3)

   > **First publish of a brand-new package.** npm only lets you add a trusted
   > publisher to a package that **already exists**, so the very first publish
   > (the initial `0.1.0`) can't use OIDC. Bootstrap it once with a short-lived
   > [granular access token](https://docs.npmjs.com/creating-and-viewing-access-tokens):
   >
   > ```sh
   > # 1. Merge the open version PR first, so `trunk` carries the real
   > #    version. A fresh clone of `trunk` is still at 0.0.0, and publishing
   > #    that puts a placeholder 0.0.0 on the registry forever.
   > vp install
   > vp run -r build
   > ls -la packages/<name>/dist/index.js   # ~100 kB (bcrypt ~45 kB), not ~5 kB — see below
   > # 2. `pnpm publish`, NOT `npm publish`: this is a pnpm workspace declared in
   > #    pnpm-workspace.yaml, and npm's `-w` flag only reads a `workspaces`
   > #    field in package.json, so `npm publish -w <name>` fails outright here.
   > cd packages/<name> && pnpm publish --access public --no-git-checks
   > ```
   >
   > Then add the trusted publisher and let OIDC handle every release after.
   > (Tracked upstream in [npm/cli#8544](https://github.com/npm/cli/issues/8544).)

3. **Deploy the repository settings.** [`alchemy.run.ts`](../alchemy.run.ts)
   declares them, and the owner runs it, never CI or an agent:

   ```sh
   vp run github:plan     # what differs from the live settings
   vp run github:deploy   # applies it
   ```

   Both need a `GITHUB_TOKEN` with admin access to this repository, and
   `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` for the state store, from
   the environment or an untracked `.env`. It sets:
   - the `release` environment, limited to `trunk`, with no required reviewers.
     The Release workflow's `publish` job, the only one that can publish, runs
     in it, so only a run from `trunk` can mint the OIDC token npm trusts.
     Nothing pauses that job: merging the version PR publishes. The `version`
     job, which refreshes the version PR, runs outside it. Deploy **before** the workflow first
     runs: GitHub otherwise creates `release` on first use with no protection
     rules;
   - a ruleset on the default branch: a pull request and the `ci` check
     required, no force pushes or deletion, no bypass actors;
   - a tag ruleset over `@thomasfosterau/*` that blocks updates and deletion;
   - immutable releases, Dependabot alerts, private vulnerability reporting, and
     secret scanning with push protection.

## The wasm is built in the build job

The `build` job runs `vp run release:pack`, which builds every package (each
package's `build:wasm` task) before packing — so that job needs a Rust
toolchain with the `wasm32-unknown-unknown` target. rustup installs both there
from `rust-toolchain.toml`, as in CI. The publish job has no Rust, no Node
dependencies and no build: it only publishes the tarballs `build` packed.

The published `dist/` embeds the compiled wasm as a base64 constant, so what
lands on npm is self-contained: **consumers need no Rust toolchain.** Verify a
release by checking that `dist/index.js` is ~100 kB rather than ~5 kB — a build
that silently skipped `build:wasm` would be the small one.

## How a release happens

1. **Land changesets.** Every change that should appear in the changelog ships
   with a changeset — a markdown file in `.changeset/` created by
   `vp run changeset` (pick the affected package(s) and a bump type). Preview
   what is pending with `vp exec changeset status`.

2. **Version Packages PR (automatic).** On every push to `trunk`, the Release
   workflow runs `vp run version` (`changeset version`): it consumes the pending
   changesets, bumps the affected `package.json` versions, and writes each
   package's `CHANGELOG.md` on the `changeset-release/trunk` branch, then opens
   (or updates) a **"chore: version packages"** PR, assigns it to the owner and
   starts CI on it. The PR's own `pull_request` run, started by
   github-actions[bot], stops at "action required" and reports nothing, so the
   job dispatches `ci.yml` on `changeset-release/trunk`, and that run gives
   the PR its `ci` check. To re-run it by
   hand, run the CI workflow on that branch from the Actions tab.
   This step runs outside the
   `release` environment. Review the PR before merging it: the merge is the
   approval to publish.

3. **Release (on merge).** Merging the version PR leaves no
   changesets and a version not yet on npm, so the workflow runs three jobs:

   - **Build and pack** (`contents: read`, no `id-token`) installs with
     `--ignore-scripts`, builds, and runs `vp run release:pack`:
     [`scripts/release.ts`](../scripts/release.ts) packs each public package
     whose version isn't on npm into `release/` with a CycloneDX SBOM
     (`pnpm sbom --prod`, carrying the tarball's SHA-512) and lists them in
     `release/manifest.json`. The SHA-256 of every file leaves as a job output.
     It fails unless the commit is the merge of the `chore: version packages`
     PR the workflow opened, so a PR that edits a `version` by hand publishes
     nothing.
   - **Publish to npm** runs in the `release` environment, straight after
     the build, and is the only job with `id-token: write`. It installs
     and builds nothing: it downloads the artifact outside its working
     directory, checks every file against the build job's digests and the
     manifest's names and versions, and publishes each tarball with
     `vp pm publish <path> -- --ignore-scripts`, with pnpmfiles off. pnpm does
     the OIDC trusted-publishing exchange with provenance; a version already
     on npm is skipped, so a partial run can be re-run.
   - **Tag and release** checks the digests, installs
     [gitsign](https://github.com/sigstore/gitsign) (pinned by SHA-256) and runs
     `node scripts/release.ts tag`, which pushes a `<name>@<version>` tag signed
     keylessly with Sigstore and creates the GitHub release with that
     version's CHANGELOG section and SBOM. It has no environment, so its OIDC
     token can't publish to npm.

   `vp run release:pack` locally is the dry run: it builds and packs what the
   workflow would publish, and publishes nothing.

## A note on the Rust version

`Cargo.toml` pins `publish = false` on the crate: the crate itself is not
published to crates.io, only the npm package that embeds its compiled output.
The crate version is independent of the npm package version — Changesets bumps
the latter, and nothing bumps the former automatically.

## Manual fallback

If the workflow can't open the PR (e.g. setting #1 above is still off), the
`changeset-release/trunk` branch is still pushed with the correct version bump —
open the version PR from that branch by hand. You can also run the
version step locally:

```sh
vp run version          # apply pending changesets -> bumps + CHANGELOGs
git switch -c version-packages
git commit -am "Version Packages"
# open a PR; merging it triggers the release jobs
```
