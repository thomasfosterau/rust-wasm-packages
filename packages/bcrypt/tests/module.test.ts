/**
 * The wrapper's handling of the module itself: its import surface, recovering
 * from a trap, and a refusal or error it did not expect. Each test loads a
 * fresh copy of the package, so it can swap the module's exports from the
 * first instantiation.
 *
 * @module tests/module
 */

import { afterEach, describe, expect, it, vi } from "vite-plus/test";
import type * as Package from "../src/index.ts";

const STORED = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";
const PASSWORD = "correctbatteryhorsestapler";

const Instance = WebAssembly.Instance;

afterEach(() => {
  vi.restoreAllMocks();
});

async function load(): Promise<typeof Package> {
  vi.resetModules();
  return import("../src/index.ts");
}

type RawExport = (...args: number[]) => unknown;

/**
 * Load the package with every instance's `verify` export replaced by
 * `stub(real)` while `active()` holds.
 */
async function loadWithVerify(
  stub: (real: RawExport) => RawExport,
  active: () => boolean = () => true,
): Promise<typeof Package> {
  vi.spyOn(WebAssembly, "Instance").mockImplementation(function override(module, imports) {
    const real = new Instance(module, imports).exports;
    const original = real["verify"];
    if (typeof original !== "function") throw new Error("no verify export");
    const forward: RawExport = (...args) => Reflect.apply(original, undefined, args);
    const stubbed = stub(forward);
    return {
      exports: { ...real, verify: (...args: number[]) => (active() ? stubbed : forward)(...args) },
    };
  });
  return load();
}

function errorOf(run: () => unknown): Package.BcryptError {
  try {
    run();
  } catch (error) {
    if (error instanceof Error && error.name === "BcryptError") return error as Package.BcryptError;
    throw error;
  }
  throw new Error("expected a BcryptError, but nothing was thrown");
}

describe("the compiled module", () => {
  it("imports only what docs/bcrypt.md describes", async () => {
    let compiled: WebAssembly.Module | undefined;
    vi.spyOn(WebAssembly, "Instance").mockImplementation(function capture(module, imports) {
      compiled = module;
      return new Instance(module, imports);
    });
    await load();
    expect(WebAssembly.Module.imports(compiled!)).toEqual([
      { module: "./bcrypt_bg.js", name: "__wbindgen_init_externref_table", kind: "function" },
      { module: "./bcrypt_bg.js", name: "__wbindgen_generic_0000000000000001", kind: "function" },
    ]);
  });
});

const trap = () => () => {
  throw new WebAssembly.RuntimeError("unreachable");
};

describe("a trap", () => {
  it("fails with internal, wipes and replaces the instance, and the next call works", async () => {
    let trapping = true;
    const memories: WebAssembly.Memory[] = [];
    const { verify } = await loadWithVerify(trap, () => trapping);
    const instantiated = vi.mocked(WebAssembly.Instance);
    for (const result of instantiated.mock.results) {
      const memory = (result.value as WebAssembly.Instance).exports["memory"];
      if (memory instanceof WebAssembly.Memory) memories.push(memory);
    }
    const error = errorOf(() => verify(PASSWORD, STORED));
    expect(error.code).toBe("internal");
    expect(error.cause).toBeInstanceOf(WebAssembly.RuntimeError);
    expect(instantiated).toHaveBeenCalledTimes(2);
    expect(new Uint8Array(memories[0]!.buffer).every((byte) => byte === 0)).toBe(true);

    trapping = false;
    expect(verify(PASSWORD, STORED)).toBe(true);
  });

  it("leaves no instance when the replacement fails, and tries again on every call", async () => {
    const { verify } = await loadWithVerify(trap);
    const unavailable = new Error("no instance available");
    const instantiated = vi.mocked(WebAssembly.Instance).mockImplementation(function fail() {
      throw unavailable;
    });

    const error = errorOf(() => verify(PASSWORD, STORED));
    expect(error.code).toBe("internal");
    expect(error.cause).toMatchObject({
      errors: [expect.any(WebAssembly.RuntimeError), unavailable],
    });

    const failure = errorOf(() => verify(PASSWORD, STORED));
    expect(failure.code).toBe("internal");
    expect(failure.cause).toBe(unavailable);

    instantiated.mockImplementation(function real(module, imports) {
      return new Instance(module, imports);
    });
    expect(verify(PASSWORD, STORED)).toBe(true);
  });

  it("refuses an instance without the expected exports", async () => {
    vi.spyOn(WebAssembly, "Instance").mockImplementation(function empty() {
      return { exports: { __wbindgen_start: () => undefined } };
    });
    await expect(load()).rejects.toThrow("bcrypt: the module does not export the expected ABI");
  });
});

describe("a module that disagrees with the wrapper", () => {
  it("maps a refusal it does not know to internal, without retiring the instance", async () => {
    const { verify } = await loadWithVerify(() => () => {
      throw 7;
    });
    const instantiated = vi.mocked(WebAssembly.Instance).mock.calls.length;
    const error = errorOf(() => verify(PASSWORD, STORED));
    expect(error.code).toBe("internal");
    expect(error.cause).toBe(7);
    expect(vi.mocked(WebAssembly.Instance).mock.calls).toHaveLength(instantiated);
  });
});
