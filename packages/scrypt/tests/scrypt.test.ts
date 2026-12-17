/**
 * Raw scrypt against RFC 7914's vectors, `node:crypto`, and Better Auth's
 * stored format. Runs the real wasm module.
 *
 * @module tests/scrypt
 */

import { randomBytes, scryptSync } from "node:crypto";
import { describe, expect, it } from "vite-plus/test";
import { scrypt, ScryptError, type ScryptErrorCode } from "../src/index.ts";

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

function codeOf(run: () => unknown): ScryptErrorCode | undefined {
  try {
    run();
  } catch (error) {
    if (error instanceof ScryptError) return error.code;
    throw error;
  }
  return undefined;
}

describe("RFC 7914 §12 test vectors", () => {
  it.each([
    [
      "",
      "",
      16,
      1,
      1,
      "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
    ],
    [
      "password",
      "NaCl",
      1024,
      8,
      16,
      "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
    ],
    [
      "pleaseletmein",
      "SodiumChloride",
      16_384,
      8,
      1,
      "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887",
    ],
    [
      "pleaseletmein",
      "SodiumChloride",
      1_048_576,
      8,
      1,
      "2101cb9b6a511aaeaddbbe09cf70f881ec568d574a2ffd4dabe5ee9820adaa478e56fd8f4ba5d09ffa1c6d927c40f4c337304049e8a952fbcbf45c6fa77a41a4",
    ],
  ])("P=%j S=%j N=%i r=%i p=%i", (password, salt, N, r, p, expected) => {
    expect(hex(scrypt(password, salt, { N, r, p, length: 64 }))).toBe(expected);
  });
});

describe("agreement with node:crypto.scryptSync", () => {
  it.each([
    [2, 1, 1, 1],
    [16, 1, 1, 16],
    [1024, 1, 1, 32],
    [1024, 8, 1, 64],
    [2048, 3, 5, 33],
    [16_384, 8, 1, 64],
    [16_384, 16, 1, 64],
    [32_768, 8, 3, 32],
    [8192, 8, 10, 100],
  ])("N=%i r=%i p=%i length=%i", (N, r, p, length) => {
    const password = randomBytes(1 + (N % 31));
    const salt = randomBytes(16);
    const expected = scryptSync(password, salt, length, { N, r, p, maxmem: 2 ** 30 });
    expect(hex(scrypt(password, salt, { N, r, p, length }))).toBe(expected.toString("hex"));
  });

  it("encodes string passwords and salts as UTF-8, as node:crypto does", () => {
    const options = { N: 1024, r: 8, p: 1, length: 32 };
    const expected = scryptSync("pässwörd 🔑", "sält", 32, options);
    expect(hex(scrypt("pässwörd 🔑", "sält", options))).toBe(expected.toString("hex"));
  });

  it("accepts an empty password and salt", () => {
    const options = { N: 16, r: 1, p: 1, length: 16 };
    expect(hex(scrypt(new Uint8Array(), new Uint8Array(), options))).toBe(
      scryptSync("", "", 16, options).toString("hex"),
    );
  });
});

describe("Better Auth's salt:key hashes", () => {
  // Better Auth stores `${salt}:${key}`: a 16-byte random salt as hex, used as
  // the salt string itself, and a 64-byte key from scrypt(N=16384, r=16, p=1)
  // over the NFKC-normalised password, also as hex.
  const config = { N: 16_384, r: 16, p: 1, length: 64 } as const;

  function betterAuthHash(password: string): string {
    const salt = randomBytes(16).toString("hex");
    const key = scryptSync(password.normalize("NFKC"), salt, 64, { ...config, maxmem: 2 ** 27 });
    return `${salt}:${key.toString("hex")}`;
  }

  function betterAuthVerify(stored: string, password: string): boolean {
    const [salt, key] = stored.split(":");
    return hex(scrypt(password.normalize("NFKC"), salt!, config)) === key;
  }

  it("verifies a hash Better Auth's format wrote", () => {
    // "Ｐａｓｓ" in full-width forms: NFKC folds it to "Pass".
    const stored = betterAuthHash("Ｐａｓｓword1");
    expect(betterAuthVerify(stored, "Password1")).toBe(true);
    expect(betterAuthVerify(stored, "Ｐａｓｓword1")).toBe(true);
    expect(betterAuthVerify(stored, "password1")).toBe(false);
  });
});

describe("argument checks", () => {
  const valid = { N: 16, r: 1, p: 1, length: 16 };

  it.each([
    ["N not a power of two", { ...valid, N: 24 }],
    ["N = 1", { ...valid, N: 1 }],
    ["N above 2^31", { ...valid, N: 2 ** 32 }],
    ["N not an integer", { ...valid, N: 16.5 }],
    ["r = 0", { ...valid, r: 0 }],
    ["p = 0", { ...valid, p: 0 }],
    ["r·p at 2^30", { ...valid, r: 2 ** 15, p: 2 ** 15 }],
    ["more memory than wasm32 has", { ...valid, N: 2 ** 22, r: 8 }],
    ["length 0", { ...valid, length: 0 }],
    ["length above 1024", { ...valid, length: 1025 }],
    ["a password over maxPasswordBytes", { ...valid, maxPasswordBytes: 4 }],
  ])("refuses %s with invalid-parameters", (_label, options) => {
    expect(codeOf(() => scrypt("password", "salt", options))).toBe("invalid-parameters");
  });

  it("refuses options that are not an object", () => {
    // @ts-expect-error -- the options are required
    expect(codeOf(() => scrypt("password", "salt"))).toBe("invalid-parameters");
  });

  it("refuses a salt that is neither a string nor bytes, or is too long", () => {
    // @ts-expect-error -- a number is not a salt
    expect(codeOf(() => scrypt("password", 7, valid))).toBe("invalid-parameters");
    expect(codeOf(() => scrypt("password", new Uint8Array(1025), valid))).toBe(
      "invalid-parameters",
    );
  });

  it("refuses strings with a lone surrogate, which UTF-8 cannot encode", () => {
    expect(codeOf(() => scrypt("pass\uD800", "salt", valid))).toBe("invalid-parameters");
    expect(codeOf(() => scrypt("password", "s\uDC00", valid))).toBe("invalid-parameters");
  });

  it("refuses a password that is neither a string nor bytes", () => {
    // @ts-expect-error -- a number is not a password
    expect(codeOf(() => scrypt(7, "salt", valid))).toBe("invalid-parameters");
  });

  it("refuses a long string password before encoding it, and after", () => {
    expect(codeOf(() => scrypt("a".repeat(4097), "salt", valid))).toBe("invalid-parameters");
    // 2048 characters, 4098 UTF-8 bytes.
    expect(codeOf(() => scrypt("é".repeat(2049), "salt", valid))).toBe("invalid-parameters");
    expect(codeOf(() => scrypt(new Uint8Array(4097), "salt", valid))).toBe("invalid-parameters");
  });

  it("leaves a caller's password bytes as they were", () => {
    const password = new Uint8Array([1, 2, 3]);
    scrypt(password, "salt", valid);
    expect([...password]).toEqual([1, 2, 3]);
  });
});
