/**
 * Tests for the parameterised `hash` / `verify` pair, and the fixtures that
 * pin `hashPassword` / `verifyPassword` to what 0.1.1 published.
 *
 * Like `password.test.ts`, these run the real wasm module — there is no mock.
 *
 * @module tests/argon2
 */

import { afterEach, describe, expect, it, vi } from "vite-plus/test";
import {
  Argon2Error,
  hash,
  hashPassword,
  verify,
  verifyPassword,
  wasmModule,
  type Argon2ErrorCode,
} from "../src/index.ts";
import { FIXED_SALT, PUBLISHED_0_1_1, REFERENCE, VERSION_16 } from "./fixtures/hashes.ts";

const PASSWORD = "correct horse battery staple";

/** Cheap costs, so the many cases below stay fast. */
const CHEAP = { memoryKiB: 64, iterations: 1 } as const;

/** The `code` of the `Argon2Error` that `run` throws. */
function codeOf(run: () => unknown): Argon2ErrorCode | undefined {
  try {
    run();
  } catch (error) {
    if (error instanceof Argon2Error) return error.code;
    throw error;
  }
  return undefined;
}

/** The `Argon2Error` that `run` throws; anything else, or no throw, fails the test. */
function argon2ErrorOf(run: () => unknown): Argon2Error {
  try {
    run();
  } catch (error) {
    if (error instanceof Argon2Error) return error;
    throw error;
  }
  throw new Error("expected an Argon2Error, but nothing was thrown");
}

/**
 * Retire the module's live instance with a trap, and return the memory of the
 * instance that replaces it.
 */
function freshInstanceMemory(): WebAssembly.Memory {
  const Instance = WebAssembly.Instance;
  let memory: WebAssembly.Memory | undefined;
  vi.spyOn(WebAssembly, "Instance").mockImplementation(function capture(module, imports) {
    const instance = new Instance(module, imports);
    const exported = instance.exports["memory"];
    if (exported instanceof WebAssembly.Memory) memory = exported;
    return instance;
  });
  expect(codeOf(() => hash(PASSWORD, { memoryKiB: 4_194_303, iterations: 1 }))).toBe("internal");
  if (memory === undefined) throw new Error("no replacement instance was created");
  return memory;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("compatibility with 0.1.1", () => {
  it.each(PUBLISHED_0_1_1)("verifyPassword accepts a hash 0.1.1 wrote (%#)", async (fixture) => {
    expect(await verifyPassword(fixture)).toBe(true);
    expect(await verifyPassword({ hash: fixture.hash, password: `${fixture.password}!` })).toBe(
      false,
    );
  });

  it.each(PUBLISHED_0_1_1)(
    "hashPassword writes what 0.1.1 wrote for the same salt (%#)",
    async (fixture) => {
      vi.spyOn(crypto, "getRandomValues").mockImplementation((array) => {
        if (array instanceof Uint8Array) array.set(FIXED_SALT);
        return array;
      });
      expect(await hashPassword(fixture.password)).toBe(fixture.hash);
    },
  );

  it.each(PUBLISHED_0_1_1)("hash with no options matches hashPassword (%#)", (fixture) => {
    expect(hash(fixture.password, { salt: FIXED_SALT })).toBe(fixture.hash);
    expect(verify(fixture.password, fixture.hash)).toBe(true);
  });
});

describe("hash", () => {
  it.each(REFERENCE)("matches the reference implementation (%#)", (fixture) => {
    expect(hash(PASSWORD, fixture.options)).toBe(fixture.hash);
    expect(verify(PASSWORD, fixture.hash)).toBe(true);
    expect(verify("not the password", fixture.hash)).toBe(false);
  });

  it("hashes a Uint8Array as it would the same string, and leaves it intact", () => {
    const bytes = new TextEncoder().encode(PASSWORD);
    expect(hash(bytes, { ...CHEAP, salt: FIXED_SALT })).toBe(
      hash(PASSWORD, { ...CHEAP, salt: FIXED_SALT }),
    );
    expect(new TextDecoder().decode(bytes)).toBe(PASSWORD);
  });

  it("generates a fresh salt of the requested length", () => {
    const first = hash(PASSWORD, { ...CHEAP, saltLength: 8 });
    const second = hash(PASSWORD, { ...CHEAP, saltLength: 8 });
    expect(first).not.toBe(second);
    // 8 bytes are 11 unpadded base64 characters.
    expect(first.split("$")[4]).toHaveLength(11);
  });

  it.each([
    ["the smallest memory cost for one lane", { memoryKiB: 8, iterations: 1 }],
    ["the smallest memory cost for four lanes", { memoryKiB: 32, iterations: 1, parallelism: 4 }],
    ["the shortest digest", { ...CHEAP, hashLength: 10 }],
    ["the longest digest", { ...CHEAP, hashLength: 64 }],
    ["the shortest salt", { ...CHEAP, salt: new Uint8Array(8) }],
    ["the longest salt", { ...CHEAP, salt: new Uint8Array(48) }],
    ["the shortest generated salt", { ...CHEAP, saltLength: 8 }],
    ["the longest generated salt", { ...CHEAP, saltLength: 48 }],
  ])("accepts %s", (_label, options) => {
    expect(verify(PASSWORD, hash(PASSWORD, options))).toBe(true);
  });

  it.each([
    ["an unknown variant", { variant: "argon2x" as "argon2id" }],
    ["a memory cost below 8 KiB per lane", { memoryKiB: 7 }],
    ["a memory cost below 8 KiB for each of four lanes", { memoryKiB: 31, parallelism: 4 }],
    ["a fractional memory cost", { memoryKiB: 64.5 }],
    ["a memory cost beyond wasm32", { memoryKiB: 4_194_304 }],
    ["a NaN memory cost", { memoryKiB: Number.NaN }],
    ["zero iterations", { iterations: 0 }],
    ["fractional iterations", { iterations: 1.5 }],
    ["iterations beyond 32 bits", { iterations: 2 ** 32 }],
    ["zero lanes", { parallelism: 0 }],
    ["more lanes than argon2 allows", { parallelism: 0x100_0000 }],
    ["a digest one byte too short", { hashLength: 9 }],
    ["a digest one byte too long", { hashLength: 65 }],
    ["a salt one byte too short", { salt: new Uint8Array(7) }],
    ["a salt one byte too long", { salt: new Uint8Array(49) }],
    ["a salt that is not bytes", { salt: "saltsalt" as unknown as Uint8Array }],
    ["a generated salt one byte too short", { saltLength: 7 }],
    ["a generated salt one byte too long", { saltLength: 49 }],
    ["both a salt and a salt length", { salt: FIXED_SALT, saltLength: 16 }],
  ])("rejects %s before entering wasm", (_label, options) => {
    const entered = vi.spyOn(WebAssembly.Instance.prototype, "exports", "get");
    expect(codeOf(() => hash(PASSWORD, options))).toBe("invalid-parameters");
    expect(entered).not.toHaveBeenCalled();
  });

  it.each([
    ["null", null],
    ["a string", "argon2id"],
    ["a number", 3],
  ])("rejects options given as %s", (_label, options) => {
    expect(codeOf(() => hash(PASSWORD, options as unknown as object))).toBe("invalid-parameters");
    expect(codeOf(() => verify(PASSWORD, REFERENCE[0].hash, options as unknown as object))).toBe(
      "invalid-parameters",
    );
  });

  it("rejects a password that is neither a string nor bytes", () => {
    expect(codeOf(() => hash(42 as unknown as string))).toBe("invalid-parameters");
    expect(codeOf(() => verify(42 as unknown as string, REFERENCE[0].hash))).toBe(
      "invalid-parameters",
    );
  });
});

describe("verify", () => {
  const stored = hash(PASSWORD, { ...CHEAP, salt: FIXED_SALT });

  it("tells a wrong password from a match without throwing", () => {
    expect(verify(PASSWORD, stored)).toBe(true);
    expect(verify("Correct horse battery staple", stored)).toBe(false);
  });

  it.each([
    ["empty", ""],
    ["not a PHC string", "not-a-hash"],
    ["a foreign PBKDF2 hash from the previous scheme", "pbkdf2-sha256$100000$c2FsdA$aGFzaA"],
    ["truncated — digest segment missing", "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ"],
    ["truncated — salt and digest missing", "$argon2id$v=19$m=19456,t=2,p=1"],
    ["a digest that is not base64", "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$!!!!!!!!!!!!!!"],
  ])("reports malformed-hash for %s", (_label, value) => {
    expect(codeOf(() => verify(PASSWORD, value))).toBe("malformed-hash");
  });

  it.each([
    ["another algorithm", "$scrypt$ln=16,r=8,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"],
    ["an unknown argon2 version", stored.replace("v=19", "v=20")],
    ["a memory cost argon2 does not allow", stored.replace("m=64", "m=4")],
    [
      "a salt shorter than argon2 allows",
      "$argon2id$v=19$m=64,t=1,p=1$c2FsdA$aGFzaGhhc2hoYXNoaGFzaA",
    ],
  ])("reports unsupported-hash for %s", (_label, value) => {
    expect(codeOf(() => verify(PASSWORD, value))).toBe("unsupported-hash");
  });

  it("verifies a version 16 hash, and reads a hash with no version as version 16", () => {
    expect(verify(PASSWORD, VERSION_16)).toBe(true);
    expect(verify(PASSWORD, VERSION_16.replace("$v=16", ""))).toBe(true);
    expect(verify(PASSWORD, stored.replace("$v=19", ""))).toBe(false);
  });

  describe("limits on a stored hash's costs", () => {
    it.each([
      ["memory above the default 128 MiB", stored.replace("m=64", "m=131073")],
      ["iterations above the default 10", stored.replace("t=1", "t=11")],
      ["lanes above the default 8", stored.replace("m=64", "m=128").replace("p=1", "p=9")],
      ["gigabytes of memory", stored.replace("m=64", "m=4194303")],
      ["billions of iterations", stored.replace("t=1", "t=4294967295")],
    ])("refuses %s without doing the work", (_label, hostile) => {
      // A fresh instance, warmed by one cheap verify: a refusal that did the
      // work would have to grow its memory, or run past the test timeout.
      const memory = freshInstanceMemory();
      expect(verify(PASSWORD, stored)).toBe(true);
      const before = memory.buffer.byteLength;
      expect(codeOf(() => verify(PASSWORD, hostile))).toBe("unsupported-hash");
      expect(memory.buffer.byteLength).toBe(before);
    });

    it("accepts costs exactly at a limit and refuses one above it", () => {
      const atLimit = hash(PASSWORD, { memoryKiB: 128, iterations: 3, parallelism: 2 });
      const limits = { maxMemoryKiB: 128, maxIterations: 3, maxParallelism: 2 };
      expect(verify(PASSWORD, atLimit, limits)).toBe(true);
      expect(codeOf(() => verify(PASSWORD, atLimit, { ...limits, maxMemoryKiB: 127 }))).toBe(
        "unsupported-hash",
      );
      expect(codeOf(() => verify(PASSWORD, atLimit, { ...limits, maxIterations: 2 }))).toBe(
        "unsupported-hash",
      );
      expect(codeOf(() => verify(PASSWORD, atLimit, { ...limits, maxParallelism: 1 }))).toBe(
        "unsupported-hash",
      );
    });

    it("lets a caller raise a limit", () => {
      const costly = hash(PASSWORD, { memoryKiB: 64, iterations: 11 });
      expect(codeOf(() => verify(PASSWORD, costly))).toBe("unsupported-hash");
      expect(verify(PASSWORD, costly, { maxIterations: 11 })).toBe(true);
    });

    it.each([
      ["a zero memory limit", { maxMemoryKiB: 0 }],
      ["a fractional iteration limit", { maxIterations: 1.5 }],
      ["a negative lane limit", { maxParallelism: -1 }],
    ])("rejects %s", (_label, options) => {
      expect(codeOf(() => verify(PASSWORD, stored, options))).toBe("invalid-parameters");
    });
  });

  it("rejects a stored hash that is not a string", () => {
    expect(codeOf(() => verify(PASSWORD, undefined as unknown as string))).toBe(
      "invalid-parameters",
    );
  });
});

const UNALLOCATABLE = { memoryKiB: 4_194_303, iterations: 1 } as const;

/**
 * Replace the module's instance, through a trap, with one whose exports are
 * the real ones with `overrides` in front. The overrides answer only while
 * `run` runs; afterwards they hand every call to the real export.
 */
function withOverriddenExports(
  overrides: Record<string, (...args: number[]) => number>,
  run: () => void,
): void {
  const Instance = WebAssembly.Instance;
  let active = true;
  vi.spyOn(WebAssembly, "Instance").mockImplementation(function override(module, imports) {
    const real = new Instance(module, imports).exports;
    const exports: WebAssembly.Exports = { ...real };
    for (const [name, stub] of Object.entries(overrides)) {
      const original = real[name];
      if (typeof original !== "function") throw new Error(`no export named ${name}`);
      exports[name] = (...args: number[]) =>
        active ? stub(...args) : Reflect.apply(original, undefined, args);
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

describe("a module that disagrees with the wrapper", () => {
  it.each([
    ["an invalid argument", -1, "invalid-parameters"],
    ["a failed allocation", -3, "internal"],
  ])("maps hash_with refusing %s to a typed error", (_label, code, expected) => {
    withOverriddenExports({ hash_with: () => code }, () => {
      expect(codeOf(() => hash(PASSWORD, CHEAP))).toBe(expected);
    });
  });

  it("fails hashPassword with internal when hash refuses", async () => {
    let attempt: Promise<string> | undefined;
    withOverriddenExports({ hash: () => -1 }, () => {
      attempt = hashPassword(PASSWORD);
    });
    await expect(attempt).rejects.toMatchObject({ code: "internal" });
  });

  it("fails with internal on a verify_with result it does not know", () => {
    withOverriddenExports({ verify_with: () => 7 }, () => {
      expect(codeOf(() => verify(PASSWORD, REFERENCE[0].hash))).toBe("internal");
    });
  });

  it("refuses to run on an instance without the expected exports", () => {
    vi.spyOn(WebAssembly, "Instance").mockImplementation(function empty() {
      return { exports: {} };
    });
    const error = argon2ErrorOf(() => hash(PASSWORD, UNALLOCATABLE));
    expect(error.cause).toBeInstanceOf(AggregateError);
    const [trap, replacement] = error.cause instanceof AggregateError ? error.cause.errors : [];
    expect(trap).toBeInstanceOf(WebAssembly.RuntimeError);
    expect(replacement).toEqual(
      new Argon2Error("internal", "the module does not export the expected ABI"),
    );
    vi.restoreAllMocks();
    expect(verify(PASSWORD, hash(PASSWORD, CHEAP))).toBe(true);
  });
});

describe("a failed allocation", () => {
  // Just under 4 GiB: more than a wasm32 memory can ever grow to once the
  // module's own pages are counted, so the allocation fails and the module
  // (built with `panic = "abort"`) traps.
  const unallocatable = UNALLOCATABLE;

  it("fails with internal, keeping the trap as the cause", () => {
    const error = argon2ErrorOf(() => hash(PASSWORD, unallocatable));
    expect(error.code).toBe("internal");
    expect(error.cause).toBeInstanceOf(WebAssembly.RuntimeError);
  });

  it("leaves every later call working, on a fresh instance", async () => {
    const instantiated = vi.spyOn(WebAssembly, "Instance");
    expect(codeOf(() => hash(PASSWORD, unallocatable))).toBe("internal");
    expect(instantiated).toHaveBeenCalledTimes(1);

    const next = hash(PASSWORD, { ...CHEAP, salt: FIXED_SALT });
    expect(verify(PASSWORD, next)).toBe(true);
    expect(await verifyPassword({ hash: await hashPassword(PASSWORD), password: PASSWORD })).toBe(
      true,
    );
    expect(instantiated).toHaveBeenCalledTimes(1);
  });

  it("never runs on the trapped instance again, even when it cannot be replaced", () => {
    const unavailable = new Error("no instance available");
    const instantiated = vi.spyOn(WebAssembly, "Instance").mockImplementation(function fail() {
      throw unavailable;
    });

    // The trap, with its replacement failing: both are reported.
    const error = argon2ErrorOf(() => hash(PASSWORD, unallocatable));
    expect(error.code).toBe("internal");
    expect(error.cause).toBeInstanceOf(AggregateError);
    expect(error.cause).toMatchObject({
      errors: [expect.any(WebAssembly.RuntimeError), unavailable],
    });
    expect(instantiated).toHaveBeenCalledTimes(1);

    // While no instance can be created, every call tries again, fails with
    // `internal`, and computes nothing: valid arguments, no result.
    for (const attempt of [
      () => hash(PASSWORD, { ...CHEAP, salt: FIXED_SALT }),
      () => verify(PASSWORD, REFERENCE[0].hash),
    ]) {
      const failure = argon2ErrorOf(attempt);
      expect(failure.code).toBe("internal");
      expect(failure.cause).toBe(unavailable);
    }
    expect(instantiated).toHaveBeenCalledTimes(3);

    // Once an instance can be created again, the next call creates exactly
    // one — a new one — and works.
    instantiated.mockRestore();
    const recovered = vi.spyOn(WebAssembly, "Instance");
    expect(hash(PASSWORD, REFERENCE[0].options)).toBe(REFERENCE[0].hash);
    expect(verify(PASSWORD, REFERENCE[0].hash)).toBe(true);
    expect(recovered).toHaveBeenCalledTimes(1);
  });

  it("leaves verifyPassword and hashPassword failing, not guessing, while there is no instance", async () => {
    const instantiated = vi.spyOn(WebAssembly, "Instance").mockImplementation(function fail() {
      throw new Error("no instance available");
    });
    expect(codeOf(() => hash(PASSWORD, unallocatable))).toBe("internal");
    await expect(verifyPassword(PUBLISHED_0_1_1[0])).rejects.toMatchObject({ code: "internal" });
    await expect(hashPassword(PASSWORD)).rejects.toMatchObject({ code: "internal" });
    instantiated.mockRestore();
    expect(await verifyPassword(PUBLISHED_0_1_1[0])).toBe(true);
  });
});

describe("verifyPassword's limits", () => {
  it.each([
    ["memory", "m=19456", "m=4194303"],
    ["iterations", "t=2", "t=4294967295"],
    ["parallelism", "p=1", "p=255"],
  ])(
    "returns false, without computing, for a stored hash over the %s limit",
    async (_label, from, to) => {
      const instantiated = vi.spyOn(WebAssembly, "Instance");
      const hostile = PUBLISHED_0_1_1[0].hash.replace(from, to);
      expect(await verifyPassword({ hash: hostile, password: PASSWORD })).toBe(false);
      // No trap, so no replacement instance.
      expect(instantiated).not.toHaveBeenCalled();
    },
  );

  it("computes a costlier hash once the caller raises the limit", async () => {
    const stored = hash(PASSWORD, { memoryKiB: 64, iterations: 11 });
    expect(await verifyPassword({ hash: stored, password: PASSWORD })).toBe(false);
    expect(await verifyPassword({ hash: stored, password: PASSWORD }, { maxIterations: 11 })).toBe(
      true,
    );
  });

  it("rejects invalid options instead of reading them as a wrong password", async () => {
    await expect(verifyPassword(PUBLISHED_0_1_1[0], { maxIterations: 0 })).rejects.toMatchObject({
      code: "invalid-parameters",
    });
  });
});

describe("password length", () => {
  const atLimit = "a".repeat(4096);
  const overLimit = "a".repeat(4097);
  // Two bytes per character in UTF-8, so over the limit in bytes but not in
  // UTF-16 code units.
  const wideOverLimit = "é".repeat(2049);

  it("accepts a password at the limit", async () => {
    const stored = hash(atLimit, CHEAP);
    expect(verify(atLimit, stored)).toBe(true);
    expect(await verifyPassword({ hash: await hashPassword(atLimit), password: atLimit })).toBe(
      true,
    );
  });

  it.each([
    ["a string", overLimit],
    ["a multi-byte string", wideOverLimit],
    ["bytes", new Uint8Array(4097)],
  ])("refuses %s over the limit", (_label, password) => {
    const stored = hash(PASSWORD, { ...CHEAP, salt: FIXED_SALT });
    expect(codeOf(() => hash(password, CHEAP))).toBe("invalid-parameters");
    expect(codeOf(() => verify(password, stored))).toBe("invalid-parameters");
  });

  it.each([
    ["a string", overLimit],
    ["a multi-byte string", wideOverLimit],
  ])("refuses %s over the limit in hashPassword and verifyPassword", async (_label, password) => {
    const stored = hash(PASSWORD, { ...CHEAP, salt: FIXED_SALT });
    await expect(hashPassword(password)).rejects.toMatchObject({ code: "invalid-parameters" });
    expect(await verifyPassword({ hash: stored, password })).toBe(false);
  });

  it("refuses a huge string without encoding it", () => {
    const encode = vi.spyOn(TextEncoder.prototype, "encode");
    expect(codeOf(() => hash("a".repeat(1 << 20), CHEAP))).toBe("invalid-parameters");
    expect(encode).not.toHaveBeenCalled();
  });

  it("takes a higher limit as an option", () => {
    const stored = hash(overLimit, { ...CHEAP, maxPasswordBytes: 8192 });
    expect(verify(overLimit, stored, { maxPasswordBytes: 8192 })).toBe(true);
    expect(codeOf(() => verify(overLimit, stored))).toBe("invalid-parameters");
  });
});

describe("wasmModule", () => {
  it("is the compiled module, exporting the documented C ABI", () => {
    expect(wasmModule).toBeInstanceOf(WebAssembly.Module);
    expect(new Set(WebAssembly.Module.exports(wasmModule).map((entry) => entry.name))).toEqual(
      new Set([
        "alloc",
        "dealloc",
        "hash",
        "hash_with",
        "last_ptr",
        "memory",
        "verify",
        "verify_with",
      ]),
    );
    expect(WebAssembly.Module.imports(wasmModule)).toEqual([]);
  });

  it("can be instantiated and driven by a caller directly", () => {
    const { exports } = new WebAssembly.Instance(wasmModule, {});
    expect(typeof exports["hash_with"]).toBe("function");
  });
});
