/**
 * The PHC pair, `hash` and `verify`: the format, interoperability with
 * passlib's hashes, and the limits on what a stored hash may cost. Runs the
 * real wasm module.
 *
 * @module tests/hash
 */

import { afterEach, describe, expect, it, vi } from "vite-plus/test";
import { hash, release, scrypt, ScryptError, verify, type ScryptErrorCode } from "../src/index.ts";

const PASSWORD = "correct horse battery staple";
const CHEAP = { ln: 4, r: 1, p: 1 } as const;

/** passlib's documented example (`passlib.hash.scrypt`), for "password". */
const PASSLIB =
  "$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CbdRSCdEBsjjJxD+iCs5E";

function codeOf(run: () => unknown): ScryptErrorCode | undefined {
  try {
    run();
  } catch (error) {
    if (error instanceof ScryptError) return error.code;
    throw error;
  }
  return undefined;
}

/** PHC's unpadded standard base64. */
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64").replace(/=+$/, "");

afterEach(() => {
  vi.restoreAllMocks();
});

describe("hash", () => {
  it("writes a PHC string with the default costs, a 16-byte salt and a 32-byte digest", () => {
    const stored = hash(PASSWORD);
    expect(stored).toMatch(/^\$scrypt\$ln=14,r=8,p=5\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/);
    expect(verify(PASSWORD, stored)).toBe(true);
    expect(verify("incorrect horse", stored)).toBe(false);
  });

  it("is the raw scrypt output under the salt it records", () => {
    const salt = new Uint8Array(16).fill(7);
    const stored = hash(PASSWORD, { ...CHEAP, salt, length: 40 });
    const key = scrypt(PASSWORD, salt, { N: 16, r: 1, p: 1, length: 40 });
    expect(stored).toBe(`$scrypt$ln=4,r=1,p=1$${b64(salt)}$${b64(key)}`);
  });

  it("draws a fresh salt each time, at the length asked for", () => {
    const first = hash(PASSWORD, CHEAP);
    expect(hash(PASSWORD, CHEAP)).not.toBe(first);
    expect(hash(PASSWORD, { ...CHEAP, saltLength: 48 }).split("$")[3]).toHaveLength(64);
  });

  it("hashes bytes as given", () => {
    const salt = new Uint8Array(8);
    expect(hash(new TextEncoder().encode(PASSWORD), { ...CHEAP, salt })).toBe(
      hash(PASSWORD, { ...CHEAP, salt }),
    );
  });

  it.each([
    ["ln 0", { ln: 0 }],
    ["ln 32", { ln: 32 }],
    ["r 0", { r: 0 }],
    ["p 0", { p: 0 }],
    ["r·p at 2^30", { r: 2 ** 15, p: 2 ** 15 }],
    ["a digest under 10 bytes", { length: 9 }],
    ["a digest over 64 bytes", { length: 65 }],
    ["a salt under 8 bytes", { salt: new Uint8Array(7) }],
    ["a salt over 48 bytes", { salt: new Uint8Array(49) }],
    ["a salt length under 8", { saltLength: 7 }],
    ["both salt and saltLength", { salt: new Uint8Array(16), saltLength: 16 }],
    ["a salt that is not bytes", { salt: "salt" }],
  ])("refuses %s with invalid-parameters", (_label, options) => {
    // @ts-expect-error -- some cases pass the wrong type on purpose
    expect(codeOf(() => hash(PASSWORD, { ...CHEAP, ...options }))).toBe("invalid-parameters");
  });

  it("refuses options that are not an object", () => {
    // @ts-expect-error -- null is not a way to omit the options
    expect(codeOf(() => hash(PASSWORD, null))).toBe("invalid-parameters");
  });
});

describe("verify", () => {
  it("verifies passlib's hash, at N = 2^16", () => {
    expect(verify("password", PASSLIB)).toBe(true);
    expect(verify("passwort", PASSLIB)).toBe(false);
  });

  it.each([
    ["an empty string", ""],
    ["text", "not a hash"],
    ["no digest", "$scrypt$ln=4,r=1,p=1$c2FsdHNhbHQ"],
    ["no salt or digest", "$scrypt$ln=4,r=1,p=1"],
    [
      "bad base64",
      "$scrypt$ln=4,r=1,p=1$!!!!!!!!!!!!!!!!!!!!!!$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ],
  ])("refuses %s as malformed-hash", (_label, stored) => {
    expect(codeOf(() => verify(PASSWORD, stored))).toBe("malformed-hash");
  });

  it.each([
    ["another algorithm", hash(PASSWORD, CHEAP).replace("$scrypt$", "$argon2id$")],
    ["a version field", hash(PASSWORD, CHEAP).replace("$scrypt$", "$scrypt$v=1$")],
    ["an unknown parameter", hash(PASSWORD, CHEAP).replace("p=1", "p=1,x=2")],
    ["ln 0", hash(PASSWORD, CHEAP).replace("ln=4", "ln=0")],
    ["r 0", hash(PASSWORD, CHEAP).replace("r=1", "r=0")],
    ["a salt under 8 bytes", `$scrypt$ln=4,r=1,p=1$c2FsdA$${"A".repeat(43)}`],
  ])("refuses %s as unsupported-hash", (_label, stored) => {
    expect(codeOf(() => verify(PASSWORD, stored))).toBe("unsupported-hash");
  });

  it("checks the stored hash's costs against the limits", () => {
    const stored = hash(PASSWORD, { ln: 10, r: 4, p: 2 });
    // 128·4·(1024 + 2) bytes: 513 KiB.
    expect(verify(PASSWORD, stored, { maxMemoryKiB: 513, maxLn: 10, maxR: 4, maxP: 2 })).toBe(true);
    expect(codeOf(() => verify(PASSWORD, stored, { maxMemoryKiB: 512 }))).toBe("unsupported-hash");
    expect(codeOf(() => verify(PASSWORD, stored, { maxLn: 9 }))).toBe("unsupported-hash");
    expect(codeOf(() => verify(PASSWORD, stored, { maxR: 3 }))).toBe("unsupported-hash");
    expect(codeOf(() => verify(PASSWORD, stored, { maxP: 1 }))).toBe("unsupported-hash");
  });

  it("refuses an expensive stored hash before growing the module's memory", () => {
    const Instance = WebAssembly.Instance;
    let memory: WebAssembly.Memory | undefined;
    vi.spyOn(WebAssembly, "Instance").mockImplementation(function capture(module, imports) {
      const instance = new Instance(module, imports);
      const exported = instance.exports["memory"];
      if (exported instanceof WebAssembly.Memory) memory = exported;
      return instance;
    });
    release();
    hash("warm", CHEAP);
    const before = memory!.buffer.byteLength;

    // 128 · 8 · 2^30 bytes: a terabyte, were it ever reserved.
    const hostile = hash(PASSWORD, CHEAP).replace("ln=4", "ln=30").replace("r=1", "r=8");
    expect(codeOf(() => verify(PASSWORD, hostile, { maxLn: 31, maxR: 8 }))).toBe(
      "unsupported-hash",
    );
    expect(codeOf(() => verify(PASSWORD, hostile))).toBe("unsupported-hash");
    expect(memory!.buffer.byteLength).toBe(before);
  });

  it.each([
    ["maxMemoryKiB", { maxMemoryKiB: 0 }],
    ["maxLn", { maxLn: 32 }],
    ["maxR", { maxR: 0.5 }],
    ["maxP", { maxP: -1 }],
    ["maxPasswordBytes", { maxPasswordBytes: 0 }],
  ])("refuses an invalid %s", (_label, options) => {
    expect(codeOf(() => verify(PASSWORD, PASSLIB, options))).toBe("invalid-parameters");
  });

  it("refuses a stored hash that is not a string, and options that are not an object", () => {
    // @ts-expect-error -- the stored hash is a string
    expect(codeOf(() => verify(PASSWORD, 7))).toBe("invalid-parameters");
    // @ts-expect-error -- null is not a way to omit the options
    expect(codeOf(() => verify(PASSWORD, PASSLIB, null))).toBe("invalid-parameters");
  });
});
