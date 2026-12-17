/**
 * Checks that no password bytes are left in the module's linear memory after
 * a call: not the glue's copy of the input, and not the key bcrypt pads it
 * into. Runs the real wasm module.
 *
 * @module tests/wipe
 */

import * as bcryptjs from "bcryptjs";
import { afterEach, describe, expect, it, vi } from "vite-plus/test";
import type * as Package from "../src/index.ts";

/** 64 bytes no hash or allocator bookkeeping will produce by chance. */
const MARKER = "Zq7!".repeat(16);
/** A slice long enough to rule out coincidence, short enough to catch a partial copy. */
const NEEDLE = new TextEncoder().encode(MARKER).subarray(0, 12);
const STORED = bcryptjs.hashSync(MARKER, 4);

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

/** A fresh copy of the package, and the memory of the instance it runs on. */
async function load(): Promise<[typeof Package, WebAssembly.Memory]> {
  let memory: WebAssembly.Memory | undefined;
  vi.spyOn(WebAssembly, "Instance").mockImplementation(function capture(module, imports) {
    const instance = new Instance(module, imports);
    const exported = instance.exports["memory"];
    if (exported instanceof WebAssembly.Memory) memory = exported;
    return instance;
  });
  vi.resetModules();
  const loaded = await import("../src/index.ts");
  if (memory === undefined) throw new Error("no instance was created");
  return [loaded, memory];
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("password residue in linear memory", () => {
  it.each([
    ["a match", MARKER],
    ["a mismatch", `${MARKER.slice(0, 40)}different`],
  ])("is gone after %s", async (_label, password) => {
    const [{ verify }, memory] = await load();
    verify(password, STORED);
    expect(contains(new Uint8Array(memory.buffer), NEEDLE)).toBe(false);
  });

  it("is gone after a refusal", async () => {
    const [{ verify }, memory] = await load();
    expect(() => verify(MARKER, `${STORED.slice(0, -1)}=`)).toThrow("not a bcrypt hash");
    expect(contains(new Uint8Array(memory.buffer), NEEDLE)).toBe(false);
  });

  it("would be found if it were there", async () => {
    const [, memory] = await load();
    new Uint8Array(memory.buffer).set(NEEDLE, 1024);
    expect(contains(new Uint8Array(memory.buffer), NEEDLE)).toBe(true);
  });
});
