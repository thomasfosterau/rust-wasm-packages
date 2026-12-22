/**
 * The Release workflow's scripts (docs/PUBLISHING.md), on Node built-ins only.
 * `pack [<out>]`, after `vp run build`, packs every unpublished public package
 * into `release/` with a CycloneDX SBOM and a manifest; `tag <sha> [<out>]`
 * signs a tag and creates a GitHub release, with the SBOM attached, for each
 * manifest entry, skipping those already released.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

interface Entry {
  readonly name: string;
  readonly version: string;
  readonly dir: string;
  readonly tarball: string;
  readonly sbom: string;
}

interface Manifest {
  readonly name: string;
  readonly version: string;
  readonly private?: boolean | undefined;
  readonly exports: Record<string, Record<string, string>>;
  readonly dependencies?: Record<string, string> | undefined;
  readonly peerDependencies?: Record<string, string> | undefined;
  readonly optionalDependencies?: Record<string, string> | undefined;
}

const root = resolve(import.meta.dirname, "..");

const readManifest = (dir: string): Manifest =>
  // SAFETY: a workspace package's own `package.json` always has `name` and
  // `version`, and every package here has conditional `exports`; the other
  // fields `Manifest` reads are optional.
  JSON.parse(readFileSync(join(root, dir, "package.json"), "utf8"));

const isPublished = async (name: string, version: string): Promise<boolean> => {
  const url = `https://registry.npmjs.org/${name.replace("/", "%2F")}/${version}`;
  const response = await fetch(url, { headers: { accept: "application/json" } });
  if (response.status === 404) return false;
  if (response.ok) return true;
  throw new Error(`${url}: HTTP ${response.status}`);
};

/** Workspace packages, each after the workspace packages it depends on. */
const workspacePackages = (): ReadonlyArray<{ dir: string; manifest: Manifest }> => {
  const all = readdirSync(join(root, "packages"))
    .map((name) => join("packages", name))
    .filter((dir) => existsSync(join(root, dir, "package.json")))
    .map((dir) => ({ dir, manifest: readManifest(dir) }));
  const byName = new Map(all.map((pkg) => [pkg.manifest.name, pkg]));
  const ordered: Array<(typeof all)[number]> = [];
  const visiting = new Set<string>();
  const visit = (pkg: (typeof all)[number]): void => {
    if (ordered.includes(pkg)) return;
    if (visiting.has(pkg.manifest.name)) throw new Error(`cycle at ${pkg.manifest.name}`);
    visiting.add(pkg.manifest.name);
    const { dependencies, peerDependencies, optionalDependencies } = pkg.manifest;
    for (const dep of Object.keys({
      ...dependencies,
      ...peerDependencies,
      ...optionalDependencies,
    })) {
      const internal = byName.get(dep);
      if (internal !== undefined) visit(internal);
    }
    visiting.delete(pkg.manifest.name);
    ordered.push(pkg);
  };
  all.forEach(visit);
  return ordered;
};

/**
 * A CycloneDX SBOM of the package's production dependencies as the lockfile
 * resolves them, whose root component carries the tarball's SHA-512, so the
 * SBOM names the exact file published.
 */
const writeSbom = (name: string, tarballPath: string, sbomPath: string): void => {
  // `vp pm` has no `sbom`; the pnpm it pins is on PATH.
  execFileSync(
    "pnpm",
    ["--filter", name, "sbom", "--sbom-format", "cyclonedx", "--prod", "--out", sbomPath],
    { cwd: root, stdio: ["ignore", "inherit", "inherit"] },
  );
  // SAFETY: `pnpm sbom --sbom-format cyclonedx` writes a CycloneDX document,
  // which always has `metadata.component` for the package it describes.
  const bom: {
    metadata: { component: { hashes?: Array<{ alg: string; content: string }> } };
  } = JSON.parse(readFileSync(sbomPath, "utf8"));
  const digest = createHash("sha512").update(readFileSync(tarballPath)).digest("hex");
  bom.metadata.component.hashes = [{ alg: "SHA-512", content: digest }];
  writeFileSync(sbomPath, `${JSON.stringify(bom, null, 2)}\n`);
};

/** Refuses a tarball without a file its `exports` name, as when its build never ran. */
const checkExports = (manifest: Manifest, files: ReadonlyArray<{ readonly path: string }>) => {
  const packed = new Set(files.map(({ path }) => path));
  const missing = Object.values(manifest.exports)
    .flatMap((conditions) => Object.values(conditions))
    .filter((target) => !packed.has(target.replace(/^\.\//, "")));
  if (missing.length > 0) {
    throw new Error(`${manifest.name} packs without ${missing.join(", ")}: is it built?`);
  }
};

const pack = async (out: string): Promise<void> => {
  mkdirSync(out, { recursive: true });
  const candidates = workspacePackages().filter(({ manifest }) => manifest.private !== true);
  const published = await Promise.all(
    candidates.map(({ manifest }) => isPublished(manifest.name, manifest.version)),
  );
  const entries: Array<Entry> = [];
  for (const [i, { dir, manifest }] of candidates.entries()) {
    if (published[i]) continue;
    // SAFETY: `pnpm pack --json` prints one object whose `filename` is the
    // tarball's absolute path and whose `files` list what it holds.
    // pnpm rewrites `catalog:` and `workspace:` specifiers as it packs.
    const packed: {
      readonly filename: string;
      readonly files: ReadonlyArray<{ readonly path: string }>;
    } = JSON.parse(
      execFileSync("vp", ["pm", "pack", "--pack-destination", out, "--json"], {
        cwd: join(root, dir),
        encoding: "utf8",
        stdio: ["ignore", "pipe", "inherit"],
      }),
    );
    checkExports(manifest, packed.files);
    const tarball = packed.filename.slice(packed.filename.lastIndexOf("/") + 1);
    const sbom = tarball.replace(/\.tgz$/, ".cdx.json");
    writeSbom(manifest.name, join(out, tarball), join(out, sbom));
    entries.push({ name: manifest.name, version: manifest.version, dir, tarball, sbom });
    console.log(`packed ${manifest.name}@${manifest.version}`);
  }
  writeFileSync(join(out, "manifest.json"), `${JSON.stringify(entries, null, 2)}\n`);
  if (entries.length === 0) console.log("nothing to publish");
};

/** The body of `## <version>` in a Changesets CHANGELOG. */
const changelogSection = (dir: string, version: string): string => {
  const path = join(root, dir, "CHANGELOG.md");
  if (!existsSync(path)) return "";
  const lines = readFileSync(path, "utf8").split("\n");
  const start = lines.findIndex((line) => line.trim() === `## ${version}`);
  if (start === -1) return "";
  const end = lines.findIndex((line, i) => i > start && line.startsWith("## "));
  return lines
    .slice(start + 1, end === -1 ? undefined : end)
    .join("\n")
    .trim();
};

const gh = (args: ReadonlyArray<string>, input?: string): void => {
  execFileSync("gh", args, { input, stdio: ["pipe", "inherit", "inherit"] });
};

/** Git with `GH_TOKEN` as an HTTP header from the environment: never on disk or argv. */
const git = (args: ReadonlyArray<string>): string => {
  const token = process.env["GH_TOKEN"] ?? "";
  if (token === "") throw new Error("GH_TOKEN is required to push tags");
  const basic = Buffer.from(`x-access-token:${token}`).toString("base64");
  return execFileSync("git", args, {
    cwd: root,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
    env: {
      ...process.env,
      GIT_CONFIG_COUNT: "1",
      GIT_CONFIG_KEY_0: "http.https://github.com/.extraheader",
      GIT_CONFIG_VALUE_0: `AUTHORIZATION: basic ${basic}`,
    },
  }).trim();
};

/** The commit `origin`'s tag points at (peeled), or `undefined` when there is none. */
const remoteTagCommit = (tag: string): string | undefined => {
  const refs = new Map(
    git(["ls-remote", "--tags", "origin", `refs/tags/${tag}`, `refs/tags/${tag}^{}`])
      .split("\n")
      .filter((line) => line !== "")
      .map((line) => {
        const [sha = "", ref = ""] = line.split("\t");
        return [ref, sha] as const;
      }),
  );
  return refs.get(`refs/tags/${tag}^{}`) ?? refs.get(`refs/tags/${tag}`);
};

/**
 * An annotated tag signed by the configured signer (gitsign in the Release
 * workflow), pushed to `origin`. A re-run keeps a tag already on `sha` and
 * refuses one anywhere else.
 */
const signedTag = (tag: string, sha: string): void => {
  const existing = remoteTagCommit(tag);
  if (existing === sha) {
    console.log(`already tagged ${tag}`);
    return;
  }
  if (existing !== undefined) throw new Error(`${tag} tags ${existing}, not ${sha}`);
  git(["tag", "--sign", "--message", tag, tag, sha]);
  git(["push", "origin", `refs/tags/${tag}`]);
  console.log(`signed and pushed ${tag}`);
};

const released = (tag: string): boolean => {
  try {
    execFileSync("gh", ["release", "view", tag], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
};

const tag = (sha: string, out: string): void => {
  // SAFETY: `pack` wrote this file from `Entry` values, and the artifact
  // carries it unchanged between jobs of one run.
  const entries: ReadonlyArray<Entry> = JSON.parse(
    readFileSync(join(out, "manifest.json"), "utf8"),
  );
  for (const entry of entries) {
    const name = `${entry.name}@${entry.version}`;
    if (released(name)) {
      console.log(`already released ${name}`);
      continue;
    }
    signedTag(name, sha);
    // `--verify-tag` releases the signed tag rather than creating a bare one.
    // With immutable releases on, the SBOM has to be attached here: assets
    // can't be added once the release is published.
    gh(
      [
        "release",
        "create",
        name,
        join(out, entry.sbom),
        "--verify-tag",
        "--title",
        name,
        "--notes-file",
        "-",
      ],
      changelogSection(entry.dir, entry.version),
    );
    console.log(`released ${name}`);
  }
};

const defaultOut = join(root, "release");
const [command, ...args] = process.argv.slice(2);
if (command === "pack") await pack(resolve(args[0] ?? defaultOut));
else if (command === "tag" && args[0] !== undefined && args[0] !== "")
  tag(args[0], resolve(args[1] ?? defaultOut));
else throw new Error("usage: node scripts/release.ts pack [<out>] | tag <sha> [<out>]");
