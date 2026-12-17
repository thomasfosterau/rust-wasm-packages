/**
 * Checks that no password bytes are left in the module's linear memory after
 * a call: not the input copies, and not scrypt's working memory, which is
 * password-equivalent. Runs the real wasm module.
 *
 * @module tests/wipe
 */

import { pbkdf2Sync } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test";
import { hash, scrypt, verify } from "../src/index.ts";

/** 64 bytes no hash, salt or allocator bookkeeping will produce by chance. */
const MARKER = "Zq7!".repeat(16);
const MARKER_BYTES = new TextEncoder().encode(MARKER);
/** A slice long enough to rule out coincidence, short enough to catch a partial copy. */
const NEEDLE = MARKER_BYTES.subarray(0, 12);
const SALT = new Uint8Array(16).fill(9);

const CHEAP = { ln: 4, r: 8, p: 1 } as const;
/** A 2 GiB working buffer, which wasm32 cannot allocate, so the module traps. */
const UNALLOCATABLE = { ln: 21, r: 8, p: 1 } as const;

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
    ["scrypt", () => void scrypt(MARKER, SALT, { N: 16, r: 8, p: 1, length: 32 })],
  ])("is gone after %s", (_label, run) => {
    const live = captureFreshInstance();
    run();
    expect(contains(new Uint8Array(live.buffer), NEEDLE)).toBe(false);
  });

  it("is gone after a call that traps", () => {
    const live = captureFreshInstance();
    expect(() => hash(MARKER, UNALLOCATABLE)).toThrow("the computation failed");
    expect(contains(new Uint8Array(live.buffer), NEEDLE)).toBe(false);
  });

  it("leaves none of scrypt's working memory, from which the key can be recomputed", () => {
    // B = PBKDF2-HMAC-SHA256(P, S, 1, p * 128 * r) (RFC 7914, section 6), before ROMix.
    const blocks = new Uint8Array(pbkdf2Sync(MARKER_BYTES, SALT, 1, 128 * CHEAP.r, "sha256"));
    const live = captureFreshInstance();
    scrypt(MARKER, SALT, { N: 2 ** CHEAP.ln, r: CHEAP.r, p: CHEAP.p, length: 32 });
    expect(contains(new Uint8Array(live.buffer), blocks.subarray(16, 28))).toBe(false);
    expect(contains(new Uint8Array(live.buffer), blocks.subarray(528, 540))).toBe(false);
  });
});
