/**
 * The profiles and implementations the benchmark compares. Every
 * implementation hashes to a PHC string and verifies one, so the same table
 * drives the timings and the cross-verification matrix.
 */

import { Buffer } from "node:buffer";
import * as nodeCrypto from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export interface Profile {
  readonly name: string;
  readonly memoryKiB: number;
  readonly iterations: number;
  readonly parallelism: number;
  readonly note: string;
}

/** The OWASP Password Storage Cheat Sheet's argon2id options, and RFC 9106's second. */
export const profiles: readonly Profile[] = [
  { name: "owasp-46m", memoryKiB: 47_104, iterations: 1, parallelism: 1, note: "OWASP first" },
  {
    name: "owasp-19m",
    memoryKiB: 19_456,
    iterations: 2,
    parallelism: 1,
    note: "OWASP second; this package's default",
  },
  { name: "owasp-12m", memoryKiB: 12_288, iterations: 3, parallelism: 1, note: "OWASP third" },
  {
    name: "rfc9106-64m",
    memoryKiB: 65_536,
    iterations: 3,
    parallelism: 4,
    note: "RFC 9106 second recommended",
  },
];

export const HASH_BYTES = 32;
export const SALT_BYTES = 16;

export interface Implementation {
  readonly name: string;
  /** The package and version, or the runtime that provides it. */
  readonly source: () => Promise<string>;
  /** Why it can't run here, or undefined when it can. */
  readonly unavailable: () => string | undefined;
  readonly hash: (password: string, salt: Uint8Array, profile: Profile) => Promise<string>;
  readonly verify: (phc: string, password: string) => Promise<boolean>;
}

const b64 = (bytes: Uint8Array): string =>
  Buffer.from(bytes).toString("base64").replace(/=+$/u, "");

/** Encodes a raw argon2id tag as a PHC string, for the implementations that return bytes. */
function encode(salt: Uint8Array, tag: Uint8Array, profile: Profile): string {
  const { memoryKiB: m, iterations: t, parallelism: p } = profile;
  return `$argon2id$v=19$m=${m},t=${t},p=${p}$${b64(salt)}$${b64(tag)}`;
}

interface Parsed {
  readonly profile: Profile;
  readonly salt: Uint8Array;
  readonly tag: Uint8Array;
}

const PHC = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/u;

function parse(phc: string): Parsed | undefined {
  const match = PHC.exec(phc);
  if (match === null) return undefined;
  const [, m, t, p, salt, tag] = match;
  return {
    profile: {
      name: "parsed",
      memoryKiB: Number(m),
      iterations: Number(t),
      parallelism: Number(p),
      note: "",
    },
    salt: Buffer.from(salt ?? "", "base64"),
    tag: Buffer.from(tag ?? "", "base64"),
  };
}

/** Verifies by recomputing the tag with a raw implementation. */
async function recompute(
  phc: string,
  password: string,
  raw: (
    password: string,
    salt: Uint8Array,
    profile: Profile,
    length: number,
  ) => Promise<Uint8Array>,
): Promise<boolean> {
  const parsed = parse(phc);
  if (parsed === undefined) return false;
  const tag = await raw(password, parsed.salt, parsed.profile, parsed.tag.length);
  return tag.length === parsed.tag.length && nodeCrypto.timingSafeEqual(tag, parsed.tag);
}

function versionOf(name: string): Promise<string> {
  // Some packages don't export package.json, so resolve the entry and walk up.
  let directory = dirname(fileURLToPath(import.meta.resolve(name)));
  for (;;) {
    try {
      const manifest: unknown = JSON.parse(readFileSync(join(directory, "package.json"), "utf8"));
      if (
        typeof manifest === "object" &&
        manifest !== null &&
        "name" in manifest &&
        manifest.name === name &&
        "version" in manifest
      ) {
        return Promise.resolve(`${name} ${String(manifest.version)}`);
      }
    } catch {
      // Not this directory; keep walking.
    }
    const parent = dirname(directory);
    if (parent === directory) return Promise.resolve(name);
    directory = parent;
  }
}

const nodeOnly = (): string | undefined =>
  typeof process === "object" && process.versions.node !== undefined ? undefined : "Node only";

const argon2Sync = (
  password: string,
  salt: Uint8Array,
  profile: Profile,
  length: number,
): Promise<Uint8Array> =>
  Promise.resolve(
    nodeCrypto.argon2Sync("argon2id", {
      message: password,
      nonce: Uint8Array.from(salt),
      parallelism: profile.parallelism,
      tagLength: length,
      memory: profile.memoryKiB,
      passes: profile.iterations,
    }),
  );

async function webCrypto(
  password: string,
  salt: Uint8Array,
  profile: Profile,
  length: number,
): Promise<Uint8Array> {
  const key = await nodeCrypto.webcrypto.subtle.importKey(
    "raw-secret",
    new TextEncoder().encode(password),
    "Argon2id",
    false,
    ["deriveBits"],
  );
  const bits = await nodeCrypto.webcrypto.subtle.deriveBits(
    {
      name: "Argon2id",
      nonce: Uint8Array.from(salt),
      parallelism: profile.parallelism,
      memory: profile.memoryKiB,
      passes: profile.iterations,
    },
    key,
    length * 8,
  );
  return new Uint8Array(bits);
}

let webCryptoSupport: string | undefined | null = null;

/** Probes Web Crypto Argon2id once; Node added it in 24.8. */
export async function probeWebCrypto(): Promise<void> {
  try {
    await webCrypto("probe", new Uint8Array(SALT_BYTES), profiles[0] ?? fail(), 4);
    webCryptoSupport = undefined;
  } catch (error) {
    webCryptoSupport = `Web Crypto Argon2id is not available (${String(error)})`;
  }
}

function fail(): never {
  throw new Error("no profiles");
}

export const implementations: readonly Implementation[] = [
  {
    name: "@thomasfosterau/argon2",
    source: async () => `${await versionOf("@thomasfosterau/argon2")}, built from this checkout`,
    unavailable: () => undefined,
    hash: async (password, salt, profile) => {
      const { hash } = await import("@thomasfosterau/argon2");
      return hash(password, {
        salt,
        hashLength: HASH_BYTES,
        memoryKiB: profile.memoryKiB,
        iterations: profile.iterations,
        parallelism: profile.parallelism,
      });
    },
    verify: async (phc, password) => {
      const { verify } = await import("@thomasfosterau/argon2");
      return verify(password, phc, { maxMemoryKiB: 65_536, maxIterations: 8, maxParallelism: 8 });
    },
  },
  {
    name: "hash-wasm",
    source: () => versionOf("hash-wasm"),
    unavailable: () => undefined,
    hash: async (password, salt, profile) => {
      const { argon2id } = await import("hash-wasm");
      return argon2id({
        password,
        salt,
        memorySize: profile.memoryKiB,
        iterations: profile.iterations,
        parallelism: profile.parallelism,
        hashLength: HASH_BYTES,
        outputType: "encoded",
      });
    },
    verify: async (phc, password) => {
      const { argon2Verify } = await import("hash-wasm");
      return argon2Verify({ password, hash: phc });
    },
  },
  {
    name: "node:crypto argon2Sync",
    source: () => Promise.resolve(`Node ${process.version}`),
    unavailable: () =>
      typeof nodeCrypto.argon2Sync === "function" ? undefined : "needs Node 24.7 or later",
    hash: async (password, salt, profile) =>
      encode(salt, await argon2Sync(password, salt, profile, HASH_BYTES), profile),
    verify: (phc, password) => recompute(phc, password, argon2Sync),
  },
  {
    name: "Web Crypto Argon2id",
    source: () => Promise.resolve(`Node ${process.version}`),
    unavailable: () => (webCryptoSupport === null ? "not probed" : webCryptoSupport),
    hash: async (password, salt, profile) =>
      encode(salt, await webCrypto(password, salt, profile, HASH_BYTES), profile),
    verify: (phc, password) => recompute(phc, password, webCrypto),
  },
  {
    name: "@node-rs/argon2",
    source: () => versionOf("@node-rs/argon2"),
    unavailable: nodeOnly,
    hash: async (password, salt, profile) => {
      const { hash } = await import("@node-rs/argon2");
      return hash(password, {
        salt,
        memoryCost: profile.memoryKiB,
        timeCost: profile.iterations,
        parallelism: profile.parallelism,
        outputLen: HASH_BYTES,
      });
    },
    verify: async (phc, password) => {
      const { verify } = await import("@node-rs/argon2");
      return verify(phc, password);
    },
  },
  {
    name: "argon2 (node-gyp)",
    source: () => versionOf("argon2"),
    unavailable: nodeOnly,
    hash: async (password, salt, profile) => {
      const argon2 = await import("argon2");
      return argon2.hash(password, {
        type: argon2.argon2id,
        salt: Buffer.from(salt),
        memoryCost: profile.memoryKiB,
        timeCost: profile.iterations,
        parallelism: profile.parallelism,
        hashLength: HASH_BYTES,
      });
    },
    verify: async (phc, password) => {
      const argon2 = await import("argon2");
      return argon2.verify(phc, password);
    },
  },
];
