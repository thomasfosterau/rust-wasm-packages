/**
 * Giving grown memory back: the high-water mark and `release`. Runs the real
 * wasm module, and watches the instances it creates.
 *
 * @module tests/memory
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test";
import {
  Argon2Error,
  hash,
  hashPassword,
  release,
  setMemoryHighWaterMark,
  verify,
  verifyPassword,
} from "../src/index.ts";

/** OWASP's server profile: 64 MiB, which outgrows the default high-water mark. */
const SERVER = { memoryKiB: 65_536, iterations: 1 } as const;
const CHEAP = { memoryKiB: 64, iterations: 1 } as const;

const Instance = WebAssembly.Instance;
/** The memory of every instance created since the test began, oldest first. */
let memories: WebAssembly.Memory[];

beforeEach(() => {
  memories = [];
  vi.spyOn(WebAssembly, "Instance").mockImplementation(function capture(module, imports) {
    const instance = new Instance(module, imports);
    const memory = instance.exports["memory"];
    if (memory instanceof WebAssembly.Memory) memories.push(memory);
    return instance;
  });
  // Start every test on an instance this file has seen being created.
  release();
  hash("warm", CHEAP);
});

afterEach(() => {
  setMemoryHighWaterMark(undefined);
  vi.restoreAllMocks();
});

const isZero = (memory: WebAssembly.Memory) =>
  new Uint8Array(memory.buffer).every((byte) => byte === 0);

describe("the high-water mark", () => {
  it("gives the memory back after a hash that grew past it, wiped", () => {
    const [grown] = memories;
    const initial = grown!.buffer.byteLength;
    hash("correct horse", SERVER);
    expect(grown!.buffer.byteLength).toBeGreaterThan(64 * 1024 * 1024);
    expect(isZero(grown!)).toBe(true);

    // The next call runs on a fresh instance, back at the initial size.
    hash("correct horse", CHEAP);
    expect(memories).toHaveLength(2);
    expect(memories[1]!.buffer.byteLength).toBeLessThanOrEqual(initial);
  });

  it("gives the memory back after a verify that grew past it", () => {
    const stored = hash("correct horse", SERVER);
    hash("warm", CHEAP);
    const live = memories.at(-1)!;
    expect(verify("correct horse", stored, { maxMemoryKiB: 65_536 })).toBe(true);
    expect(isZero(live)).toBe(true);
  });

  it("never releases on the default profile", async () => {
    const stored = await hashPassword("correct horse");
    await expect(verifyPassword({ hash: stored, password: "correct horse" })).resolves.toBe(true);
    hash("correct horse");
    expect(memories).toHaveLength(1);
  });

  it("follows a lower mark, and Infinity turns it off", () => {
    setMemoryHighWaterMark(1);
    hash("a", CHEAP);
    expect(memories).toHaveLength(1);
    hash("b", CHEAP);
    expect(memories).toHaveLength(2);

    // Every call grows past 1 KiB, so each one after "b" starts a new instance:
    // "c" makes the third, and with the mark off "d" runs on it too.
    setMemoryHighWaterMark(Number.POSITIVE_INFINITY);
    hash("c", SERVER);
    hash("d", CHEAP);
    expect(memories).toHaveLength(3);
  });

  it.each([0, -1, 1.5, Number.NaN, "38912"])("rejects %s", (kib) => {
    // SAFETY: deliberately the wrong type, as an untyped caller might pass.
    expect(() => setMemoryHighWaterMark(kib as number)).toThrow(Argon2Error);
  });
});

describe("release", () => {
  it("wipes the memory now and instantiates again on the next call", () => {
    const [live] = memories;
    release();
    expect(isZero(live!)).toBe(true);
    release();
    expect(hash("again", CHEAP)).toMatch(/^\$argon2id\$/);
    expect(memories).toHaveLength(2);
  });
});
