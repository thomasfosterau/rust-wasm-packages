/**
 * Checks that no password bytes are left in the module's linear memory after
 * a call: not the input copies, and not what the Rust side leaves on its
 * shadow stack or in the Blake2b hasher. Runs the real wasm module.
 *
 * @module tests/wipe
 */

import { createHash } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test";
import { deriveKey, hash, hashPassword, verify, verifyPassword } from "../src/index.ts";

/** 64 bytes no hash, salt or allocator bookkeeping will produce by chance. */
const MARKER = "Zq7!".repeat(16);
const MARKER_BYTES = new TextEncoder().encode(MARKER);
/** A slice long enough to rule out coincidence, short enough to catch a partial copy. */
const NEEDLE = MARKER_BYTES.subarray(0, 12);
/** The marker as an argon2 secret, which is at most 32 bytes. */
const SECRET = MARKER_BYTES.slice(0, 32);
const SALT = new Uint8Array(16).fill(9);

const CHEAP = { memoryKiB: 64, iterations: 1 } as const;
/** Over every limit `verify` enforces, so the module traps on allocation. */
const UNALLOCATABLE = { memoryKiB: 4_194_303, iterations: 1 } as const;

function contains(haystack: Uint8Array, needle: Uint8Array): boolean {
  outer: for (let start = 0; start <= haystack.length - needle.length; start += 1) {
    for (let offset = 0; offset < needle.length; offset += 1) {
      if (haystack[start + offset] !== needle[offset]) continue outer;
    }
    return true;
  }
  return false;
}

const Instance = WebAssembly.Instance;
let memory: WebAssembly.Memory | undefined;

/**
 * Replace the module's live instance with one this test can see: a trap
 * retires the current instance, and the replacement is captured here.
 */
function captureFreshInstance(): WebAssembly.Memory {
  vi.spyOn(WebAssembly, "Instance").mockImplementation(function capture(module, imports) {
    const instance = new Instance(module, imports);
    const exported = instance.exports["memory"];
    if (exported instanceof WebAssembly.Memory) memory = exported;
    return instance;
  });
  expect(() => hash("trap", UNALLOCATABLE)).toThrow("the computation failed");
  expect(memory).toBeDefined();
  return memory!;
}

beforeEach(() => {
  memory = undefined;
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("password residue in linear memory", () => {
  it.each([
    ["hash with a string", () => void hash(MARKER, CHEAP)],
    ["hash with bytes", () => void hash(MARKER_BYTES.slice(), CHEAP)],
    ["verify", () => void verify(MARKER, hash("other", CHEAP))],
    ["deriveKey", () => void deriveKey(MARKER, { ...CHEAP, salt: SALT, length: 32 })],
    ["hashPassword", () => hashPassword(MARKER)],
    [
      "verifyPassword",
      async () => void verifyPassword({ hash: await hashPassword("other"), password: MARKER }),
    ],
  ])("is gone after %s", async (_label, run) => {
    const live = captureFreshInstance();
    await run();
    expect(contains(new Uint8Array(live.buffer), NEEDLE)).toBe(false);
  });

  it.each([
    ["hash", () => void hash("other", { ...CHEAP, secret: SECRET })],
    ["verify", () => void verify("other", hash("other", CHEAP), { secret: SECRET })],
    [
      "deriveKey",
      () => void deriveKey("other", { ...CHEAP, salt: SALT, length: 32, secret: SECRET }),
    ],
  ])("is gone after %s, for the secret", (_label, run) => {
    const live = captureFreshInstance();
    run();
    expect(contains(new Uint8Array(live.buffer), NEEDLE)).toBe(false);
  });

  it("is gone after a call that traps", () => {
    const live = captureFreshInstance();
    expect(() => hash(MARKER, UNALLOCATABLE)).toThrow("the computation failed");
    expect(contains(new Uint8Array(live.buffer), NEEDLE)).toBe(false);
  });
});

function le32(value: number): Uint8Array {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, true);
  return bytes;
}

/** Bytes 16 to 28 of a 64-byte Blake2b output, clear of allocator bookkeeping. */
function clearOfBookkeeping(digest: Uint8Array): Uint8Array {
  return digest.subarray(16, 28);
}

/** argon2's H0 (RFC 9106, section 3.2) for an argon2id hash with no secret. */
function initialHash(
  password: Uint8Array,
  salt: Uint8Array,
  memoryKiB: number,
  iterations: number,
): Uint8Array {
  return new Uint8Array(
    createHash("blake2b512")
      .update(le32(1))
      .update(le32(32))
      .update(le32(memoryKiB))
      .update(le32(iterations))
      .update(le32(0x13))
      .update(le32(2))
      .update(le32(password.length))
      .update(password)
      .update(le32(salt.length))
      .update(salt)
      .update(le32(0))
      .update(le32(0))
      .digest(),
  );
}

describe("password-equivalent residue", () => {
  const salt = new Uint8Array(16).fill(7);
  const h0 = initialHash(MARKER_BYTES, salt, CHEAP.memoryKiB, CHEAP.iterations);

  it("leaves no copy of H0, from which the digest can be recomputed", () => {
    const live = captureFreshInstance();
    hash(MARKER, { ...CHEAP, salt });
    expect(contains(new Uint8Array(live.buffer), clearOfBookkeeping(h0))).toBe(false);
  });

  it("leaves none of argon2's working memory, which is password-equivalent too", () => {
    // The start of block B[0][1], H'(H0 || LE32(1) || LE32(0)) (RFC 9106, 3.2).
    const secondBlock = new Uint8Array(
      createHash("blake2b512")
        .update(new Uint8Array([0, 4, 0, 0]))
        .update(h0)
        .update(new Uint8Array([1, 0, 0, 0, 0, 0, 0, 0]))
        .digest(),
    );
    const live = captureFreshInstance();
    hash(MARKER, { ...CHEAP, salt });
    expect(contains(new Uint8Array(live.buffer), clearOfBookkeeping(secondBlock))).toBe(false);
  });
});
