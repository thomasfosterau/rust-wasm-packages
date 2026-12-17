/**
 * argon2's secret `K` and associated data `X` (RFC 9106 §3.1), and raw key
 * derivation: the RFC's test vectors, and agreement with Node's own argon2.
 *
 * @module tests/keyed
 */

import { argon2Sync } from "node:crypto";
import { describe, expect, it } from "vite-plus/test";
import {
  Argon2Error,
  deriveKey,
  hash,
  verify,
  type Argon2ErrorCode,
  type Argon2Variant,
} from "../src/index.ts";

const CHEAP = { memoryKiB: 64, iterations: 1 } as const;
const SALT = new Uint8Array(16).fill(0x5a);
const SECRET = new Uint8Array(32).fill(0xc3);
const OTHER_SECRET = new Uint8Array(32).fill(0x3c);
const ASSOCIATED_DATA = new TextEncoder().encode("user:42");

function codeOf(run: () => unknown): Argon2ErrorCode | undefined {
  try {
    run();
  } catch (error) {
    if (error instanceof Argon2Error) return error.code;
    throw error;
  }
  return undefined;
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

/** The digest of a PHC string, decoded from its unpadded base64. */
function digestOf(phc: string): Uint8Array {
  return new Uint8Array(Buffer.from(phc.split("$").at(-1)!, "base64"));
}

describe("RFC 9106 §5 test vectors", () => {
  const inputs = {
    password: new Uint8Array(32).fill(0x01),
    salt: new Uint8Array(16).fill(0x02),
    secret: new Uint8Array(8).fill(0x03),
    associatedData: new Uint8Array(12).fill(0x04),
  };

  it.each<[Argon2Variant, string]>([
    ["argon2d", "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"],
    ["argon2i", "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"],
    ["argon2id", "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"],
  ])("derives the %s tag", (variant, tag) => {
    const key = deriveKey(inputs.password, {
      variant,
      memoryKiB: 32,
      iterations: 3,
      parallelism: 4,
      salt: inputs.salt,
      secret: inputs.secret,
      associatedData: inputs.associatedData,
      length: 32,
    });
    expect(hex(key)).toBe(tag);
  });
});

describe("agreement with node:crypto", () => {
  it.each<[Argon2Variant, "argon2d" | "argon2i" | "argon2id"]>([
    ["argon2d", "argon2d"],
    ["argon2i", "argon2i"],
    ["argon2id", "argon2id"],
  ])("writes the same %s digest with a secret and associated data", (variant, algorithm) => {
    const stored = hash("correct horse", {
      ...CHEAP,
      variant,
      parallelism: 2,
      salt: SALT,
      secret: SECRET,
      associatedData: ASSOCIATED_DATA,
    });
    const expected = argon2Sync(algorithm, {
      message: "correct horse",
      nonce: SALT,
      secret: SECRET,
      associatedData: ASSOCIATED_DATA,
      memory: 64,
      passes: 1,
      parallelism: 2,
      tagLength: 32,
    });
    expect(hex(digestOf(stored))).toBe(hex(expected));
  });

  it("derives the same key", () => {
    const key = deriveKey("correct horse", { ...CHEAP, salt: SALT, secret: SECRET, length: 48 });
    const expected = argon2Sync("argon2id", {
      message: "correct horse",
      nonce: SALT,
      secret: SECRET,
      memory: 64,
      passes: 1,
      parallelism: 1,
      tagLength: 48,
    });
    expect(hex(key)).toBe(hex(expected));
  });
});

describe("a secret", () => {
  const stored = hash("correct horse", { ...CHEAP, secret: SECRET });

  it("is never written into the PHC string", () => {
    expect(stored).toMatch(/^\$argon2id\$v=19\$m=64,t=1,p=1\$[^$]+\$[^$]+$/);
    expect(stored).not.toContain(Buffer.from(SECRET).toString("base64").replace(/=+$/, ""));
  });

  it("verifies only with the same secret", () => {
    expect(verify("correct horse", stored, { secret: SECRET })).toBe(true);
    expect(verify("correct horse", stored)).toBe(false);
    expect(verify("correct horse", stored, { secret: OTHER_SECRET })).toBe(false);
    expect(verify("wrong", stored, { secret: SECRET })).toBe(false);
  });

  it("does not verify an unkeyed hash", () => {
    expect(verify("correct horse", hash("correct horse", CHEAP), { secret: SECRET })).toBe(false);
  });

  it("is the same as none when empty", () => {
    const options = { ...CHEAP, salt: SALT };
    expect(hash("correct horse", { ...options, secret: new Uint8Array() })).toBe(
      hash("correct horse", options),
    );
  });
});

describe("associated data", () => {
  it("is written into the PHC string and read back by verify", () => {
    const stored = hash("correct horse", { ...CHEAP, associatedData: ASSOCIATED_DATA });
    const encoded = Buffer.from(ASSOCIATED_DATA).toString("base64").replace(/=+$/, "");
    expect(stored).toContain(`,data=${encoded}$`);
    expect(verify("correct horse", stored)).toBe(true);
    expect(verify("correct horse", stored.replace(`,data=${encoded}`, ""))).toBe(false);
  });
});

describe("deriveKey", () => {
  it("is deterministic for the same inputs, and the salt matters", () => {
    const options = { ...CHEAP, salt: SALT, length: 32 };
    expect(hex(deriveKey("pass", options))).toBe(hex(deriveKey("pass", options)));
    expect(hex(deriveKey("pass", { ...options, salt: new Uint8Array(16) }))).not.toBe(
      hex(deriveKey("pass", options)),
    );
  });

  it("returns the requested length, beyond what a PHC string carries", () => {
    expect(deriveKey("pass", { ...CHEAP, salt: SALT, length: 4 })).toHaveLength(4);
    expect(deriveKey("pass", { ...CHEAP, salt: SALT, length: 1024 })).toHaveLength(1024);
  });

  it.each([
    ["a missing salt", { ...CHEAP, length: 32 }],
    ["a short salt", { ...CHEAP, salt: new Uint8Array(7), length: 32 }],
    ["a long salt", { ...CHEAP, salt: new Uint8Array(1025), length: 32 }],
    ["a short key", { ...CHEAP, salt: SALT, length: 3 }],
    ["a long key", { ...CHEAP, salt: SALT, length: 1025 }],
    ["a fractional key length", { ...CHEAP, salt: SALT, length: 32.5 }],
    ["an unknown variant", { ...CHEAP, salt: SALT, length: 32, variant: "argon2x" }],
  ])("rejects %s", (_label, options) => {
    // SAFETY: deliberately the wrong shape, as an untyped caller might pass.
    expect(codeOf(() => deriveKey("pass", options as never))).toBe("invalid-parameters");
  });
});

describe("option checks", () => {
  it.each([
    ["a secret over 32 bytes", { ...CHEAP, secret: new Uint8Array(33) }],
    ["a secret that is not bytes", { ...CHEAP, secret: "pepper" }],
    ["associated data over 32 bytes", { ...CHEAP, associatedData: new Uint8Array(33) }],
    ["associated data that is not bytes", { ...CHEAP, associatedData: [1, 2] }],
  ])("hash rejects %s", (_label, options) => {
    // SAFETY: deliberately the wrong shape, as an untyped caller might pass.
    expect(codeOf(() => hash("pass", options as never))).toBe("invalid-parameters");
  });

  it("verify rejects a secret over 32 bytes", () => {
    const stored = hash("pass", CHEAP);
    expect(codeOf(() => verify("pass", stored, { secret: new Uint8Array(33) }))).toBe(
      "invalid-parameters",
    );
  });
});
