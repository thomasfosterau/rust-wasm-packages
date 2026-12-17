/**
 * The wrapper's handling of the module itself: giving grown memory back,
 * recovering from a trap, and turning a refusal it did not expect into a typed
 * error. Runs the real wasm module, swapping its exports where a test needs
 * the module to disagree with the wrapper.
 *
 * @module tests/module
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test";
import {
  hash,
  release,
  scrypt,
  ScryptError,
  setMemoryHighWaterMark,
  verify,
  type ScryptErrorCode,
} from "../src/index.ts";

const PASSWORD = "correct horse battery staple";
const CHEAP = { ln: 4, r: 1, p: 1 } as const;
/** 32 MiB of `V`, which outgrows a 16 MiB mark. */
const LARGE = { ln: 15, r: 8, p: 1 } as const;
/**
 * 2 GiB of `V`: more than a wasm32 allocation can be, so the module (built
 * with `panic = "abort"`) traps before reserving anything.
 */
const UNALLOCATABLE = { ln: 21, r: 8, p: 1 } as const;

function errorOf(run: () => unknown): ScryptError {
  try {
    run();
  } catch (error) {
    if (error instanceof ScryptError) return error;
    throw error;
  }
  throw new Error("expected a ScryptError, but nothing was thrown");
}

const codeOf = (run: () => unknown): ScryptErrorCode => errorOf(run).code;

const Instance = WebAssembly.Instance;

const isZero = (memory: WebAssembly.Memory) =>
  new Uint8Array(memory.buffer).every((byte) => byte === 0);

afterEach(() => {
  setMemoryHighWaterMark(undefined);
  vi.restoreAllMocks();
});

describe("giving memory back", () => {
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
    release();
    hash("warm", CHEAP);
  });

  it("keeps the instance for the default profile and Better Auth's", () => {
    verify(PASSWORD, hash(PASSWORD));
    scrypt(PASSWORD, "salt", { N: 16_384, r: 16, p: 1, length: 64 });
    expect(memories).toHaveLength(1);
  });

  it("releases, wiped, after a call that grew past the mark", () => {
    setMemoryHighWaterMark(16_384);
    const [grown] = memories;
    const stored = hash(PASSWORD, LARGE);
    expect(isZero(grown!)).toBe(true);

    expect(verify(PASSWORD, stored)).toBe(true);
    expect(memories).toHaveLength(2);
    expect(isZero(memories[1]!)).toBe(true);
  });

  it("never releases at Infinity, and release() gives the memory back at once", () => {
    setMemoryHighWaterMark(Number.POSITIVE_INFINITY);
    hash(PASSWORD, LARGE);
    expect(memories).toHaveLength(1);
    release();
    release();
    expect(isZero(memories[0]!)).toBe(true);
    hash(PASSWORD, CHEAP);
    expect(memories).toHaveLength(2);
  });

  it.each([0, 1.5, -1, Number.NaN])("refuses a mark of %d", (kib) => {
    expect(codeOf(() => setMemoryHighWaterMark(kib))).toBe("invalid-parameters");
  });
});

describe("a failed allocation", () => {
  it("fails with internal, keeping the trap as the cause, and the next call works", () => {
    const instantiated = vi.spyOn(WebAssembly, "Instance");
    const error = errorOf(() => hash(PASSWORD, UNALLOCATABLE));
    expect(error.code).toBe("internal");
    expect(error.cause).toBeInstanceOf(WebAssembly.RuntimeError);
    expect(instantiated).toHaveBeenCalledTimes(1);

    expect(codeOf(() => scrypt(PASSWORD, "salt", { N: 2 ** 21, r: 8, p: 1, length: 32 }))).toBe(
      "internal",
    );
    expect(verify(PASSWORD, hash(PASSWORD, CHEAP))).toBe(true);
    expect(instantiated).toHaveBeenCalledTimes(2);
  });

  it("never runs on the trapped instance again, even when it cannot be replaced", () => {
    const unavailable = new Error("no instance available");
    const instantiated = vi.spyOn(WebAssembly, "Instance").mockImplementation(function fail() {
      throw unavailable;
    });

    const error = errorOf(() => hash(PASSWORD, UNALLOCATABLE));
    expect(error.code).toBe("internal");
    expect(error.cause).toMatchObject({
      errors: [expect.any(WebAssembly.RuntimeError), unavailable],
    });

    // While no instance can be created, every call tries again and fails.
    const failure = errorOf(() => hash(PASSWORD, CHEAP));
    expect(failure.code).toBe("internal");
    expect(failure.cause).toBe(unavailable);
    expect(instantiated).toHaveBeenCalledTimes(2);

    instantiated.mockRestore();
    expect(verify(PASSWORD, hash(PASSWORD, CHEAP))).toBe(true);
  });

  it("refuses an instance without the expected exports", () => {
    vi.spyOn(WebAssembly, "Instance").mockImplementation(function empty() {
      return { exports: { __wbindgen_start: () => undefined } };
    });
    const error = errorOf(() => hash(PASSWORD, UNALLOCATABLE));
    const [, replacement] = error.cause instanceof AggregateError ? error.cause.errors : [];
    expect(replacement).toEqual(
      new ScryptError("internal", "the module does not export the expected ABI"),
    );
    vi.restoreAllMocks();
    expect(verify(PASSWORD, hash(PASSWORD, CHEAP))).toBe(true);
  });
});

type RawExport = (...args: number[]) => unknown;

/**
 * Replace the module's instance, through a trap, with one whose exports are
 * the real ones with `overrides` in front; each override is given the real
 * export to call. The overrides answer only while `run` runs.
 */
function withOverriddenExports(
  overrides: Record<string, (real: RawExport, exports: WebAssembly.Exports) => RawExport>,
  run: () => void,
): void {
  let active = true;
  vi.spyOn(WebAssembly, "Instance").mockImplementation(function override(module, imports) {
    const real = new Instance(module, imports).exports;
    const exports: WebAssembly.Exports = { ...real };
    for (const [name, makeStub] of Object.entries(overrides)) {
      const original = real[name];
      if (typeof original !== "function") throw new Error(`no export named ${name}`);
      const forward: RawExport = (...args) => Reflect.apply(original, undefined, args);
      const stub = makeStub(forward, real);
      exports[name] = (...args: number[]) => (active ? stub(...args) : forward(...args));
    }
    return { exports };
  });
  expect(codeOf(() => hash(PASSWORD, UNALLOCATABLE))).toBe("internal");
  try {
    run();
  } finally {
    active = false;
  }
}

/**
 * An override that makes a raw export refuse with `refusal`: it calls the real
 * export with the argument at `position` replaced by `value`, which makes the
 * module refuse for real, then swaps the refusal it put in wasm-bindgen's
 * externref table for `refusal`. The index is the second-to-last result.
 */
function refuseWith(refusal: number, position: number, value: number) {
  return (real: RawExport, exports: WebAssembly.Exports): RawExport =>
    (...args) => {
      const result = real(...args.map((arg, index) => (index === position ? value : arg)));
      const table = exports["__wbindgen_externrefs"];
      if (!Array.isArray(result) || !(table instanceof WebAssembly.Table)) {
        throw new Error("not a refusal from a wasm-bindgen export");
      }
      table.set(Number(result.at(-2)), refusal);
      return result;
    };
}

/** `derive` and `hash` refuse `ln = 0`, their fifth raw argument (each slice is two). */
const computeRefusing = (refusal: number) => refuseWith(refusal, 4, 0);
/** `verify` refuses an empty stored value; its fourth raw argument is the length. */
const verifyRefusing = (refusal: number) => refuseWith(refusal, 3, 0);

describe("a module that disagrees with the wrapper", () => {
  it.each([
    [1, "invalid-parameters"],
    [2, "invalid-parameters"],
    [3, "internal"],
  ] as const)("maps hash and derive refusing with %i to %s", (refusal, expected) => {
    withOverriddenExports(
      { hash: computeRefusing(refusal), derive: computeRefusing(refusal) },
      () => {
        expect(codeOf(() => hash(PASSWORD, CHEAP))).toBe(expected);
        expect(codeOf(() => scrypt(PASSWORD, "salt", { N: 16, r: 1, p: 1, length: 16 }))).toBe(
          expected,
        );
      },
    );
  });

  it.each([3, 7])("maps verify refusing with %i to internal", (refusal) => {
    withOverriddenExports({ verify: verifyRefusing(refusal) }, () => {
      expect(codeOf(() => verify(PASSWORD, hash(PASSWORD, CHEAP)))).toBe("internal");
    });
  });

  it("fails with internal, without retiring the instance, on an error that is not a trap", () => {
    const thrown = new TypeError("not a trap");
    withOverriddenExports(
      {
        verify: () => () => {
          throw thrown;
        },
      },
      () => {
        const instantiated = vi.mocked(WebAssembly.Instance).mock.calls.length;
        const error = errorOf(() => verify(PASSWORD, "$scrypt$"));
        expect(error.code).toBe("internal");
        expect(error.cause).toBe(thrown);
        expect(vi.mocked(WebAssembly.Instance).mock.calls).toHaveLength(instantiated);
      },
    );
  });
});

/** The module the package instantiates, captured from its next instantiation. */
function compiledModule(): WebAssembly.Module {
  let module: WebAssembly.Module | undefined;
  vi.spyOn(WebAssembly, "Instance").mockImplementation(function capture(compiled, imports) {
    module = compiled;
    return new Instance(compiled, imports);
  });
  expect(errorOf(() => hash(PASSWORD, UNALLOCATABLE)).code).toBe("internal");
  if (module === undefined) throw new Error("no instance was created");
  return module;
}

describe("the compiled module", () => {
  it("imports only what docs/scrypt.md describes", () => {
    expect(WebAssembly.Module.imports(compiledModule())).toEqual([
      { module: "./scrypt_bg.js", name: "__wbindgen_init_externref_table", kind: "function" },
      { module: "./scrypt_bg.js", name: "__wbindgen_generic_0000000000000001", kind: "function" },
    ]);
  });
});
