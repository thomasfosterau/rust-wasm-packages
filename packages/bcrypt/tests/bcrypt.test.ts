/**
 * `verify` against published bcrypt vectors and hashes the reference
 * implementations wrote, and its handling of stored values that are not
 * bcrypt hashes. Runs the real wasm module.
 *
 * @module tests/bcrypt
 */

import * as bcryptjs from "bcryptjs";
import { describe, expect, it } from "vite-plus/test";
import { BcryptError, isBcryptHash, verify, type BcryptErrorCode } from "../src/index.ts";

function codeOf(run: () => unknown): BcryptErrorCode {
  try {
    run();
  } catch (error) {
    if (error instanceof BcryptError) return error.code;
    throw error;
  }
  throw new Error("expected a BcryptError, but nothing was thrown");
}

const STORED = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";
const STORED_PASSWORD = "correctbatteryhorsestapler";

describe("vectors", () => {
  // jBCrypt's TestBCrypt.java (OpenBSD's own regress vectors at these costs).
  it.each([
    ["", "$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s."],
    ["a", "$2a$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe"],
    ["abcdefghijklmnopqrstuvwxyz", "$2a$08$aTsUwsyowQuzRrDqFflhgekJ8d9/7Z3GV3UcgvzQW3J5zMyrTvlz."],
  ])("jBCrypt: %j", (password, stored) => {
    expect(verify(password, stored)).toBe(true);
    expect(verify(`${password}!`, stored)).toBe(false);
  });

  // Openwall's crypt_blowfish wrapper.c vectors, ASCII passwords.
  it.each([
    ["U*U", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"],
    ["U*U*", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.VGOzA784oUp/Z0DY336zx7pLYAy0lwK"],
    ["U*U*U", "$2a$05$XXXXXXXXXXXXXXXXXXXXXOAcXxm9kjPGEMsLznoKqmqw7tc8WCx4a"],
    ["", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.7uG0VCzI2bS7j6ymqJi9CdcdxiRTWNy"],
  ])("crypt_blowfish: %j", (password, stored) => {
    expect(verify(password, stored)).toBe(true);
  });

  it("verifies an 8-bit password under $2b$ and $2y$, as OpenBSD and crypt_blowfish do", () => {
    const password = new Uint8Array([0xff, 0xff, 0xa3]);
    expect(verify(password, "$2y$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e")).toBe(
      true,
    );
    expect(verify(password, "$2b$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e")).toBe(
      true,
    );
  });

  // The `bcrypt` crate's suite: hashes from an online tool, Python and Node.
  it.each([
    ["password", "$2a$04$UuTkLRZZ6QofpDOlMz32MuuxEHA43WOemOYHPz6.SjsVsyO1tDU96"],
    [STORED_PASSWORD, STORED],
    [STORED_PASSWORD, "$2a$04$n4Uy0eSnMfvnESYL.bLwuuj0U/ETSsoTpRT9GVk5bektyVVa5xnIi"],
    ["My S3cre7 P@55w0rd!", "$2b$05$HlFShUxTu4ZHHfOLJwfmCeDj/kuKFKboanXtDJXxCC7aIPTUgxNDe"],
    ["hunter2", "$2a$12$......................21jzCB1r6pN6rp5O2Ev0ejjTAboskKm"],
    ["hunter2", "$2b$12$......................21jzCB1r6pN6rp5O2Ev0ejjTAboskKm"],
    ["hunter2", "$2y$12$......................21jzCB1r6pN6rp5O2Ev0ejjTAboskKm"],
  ])("bcrypt crate: %j against %s", (password, stored) => {
    expect(verify(password, stored)).toBe(true);
  });

  it("verifies what bcryptjs writes, for every prefix", () => {
    const written = bcryptjs.hashSync("ünïcödé 🔑", 4);
    for (const prefix of ["$2a$", "$2b$", "$2y$"]) {
      const stored = prefix + written.slice(4);
      expect(verify("ünïcödé 🔑", stored)).toBe(true);
      expect(verify("unicode 🔑", stored)).toBe(false);
    }
  });

  it("takes the password as bytes", () => {
    expect(verify(new TextEncoder().encode(STORED_PASSWORD), STORED)).toBe(true);
  });
});

describe("the 72-byte limit", () => {
  // python -c 'import bcrypt; bcrypt.hashpw(b"x"*100, b"$2a$05$...")', from the bcrypt crate.
  const LONG = "$2a$05$......................YgIDy4hFBdVlc/6LHnD9mX488r9cLd2";

  it("reads only the first 72 bytes, as every bcrypt does", () => {
    expect(verify("x".repeat(100), LONG)).toBe(true);
    expect(verify("x".repeat(72), LONG)).toBe(true);
    expect(verify(`${"x".repeat(72)}anything after`, LONG)).toBe(true);
    expect(verify("x".repeat(71), LONG)).toBe(false);
  });

  it("cuts a string at 72 UTF-8 bytes, even inside a character", () => {
    // 70 ASCII bytes, then a four-byte emoji whose first two bytes count.
    const password = `${"a".repeat(70)}🔑`;
    const stored = bcryptjs.hashSync(password, 4);
    expect(verify(password, stored)).toBe(true);
    expect(verify(`${"a".repeat(70)}🔒`, stored)).toBe(true); // same first two bytes
    expect(verify(`${"a".repeat(70)}é`, stored)).toBe(false);
  });

  it("does not let a surrogate pair at the cut change the bytes before it", () => {
    const password = `${"a".repeat(71)}🔑tail`;
    const stored = bcryptjs.hashSync(password, 4);
    expect(verify(password, stored)).toBe(true);
    expect(verify(`${"a".repeat(71)}\u{1F512}`, stored)).toBe(true);
  });

  it("cuts a long byte password without changing the caller's array", () => {
    const bytes = new Uint8Array(100).fill(0x78);
    expect(verify(bytes, LONG)).toBe(true);
    expect(bytes.every((byte) => byte === 0x78)).toBe(true);
  });

  it("encodes no more of a huge string than it needs", () => {
    expect(verify("x".repeat(10_000_000), LONG)).toBe(true);
  });
});

describe("stored values that are not bcrypt hashes", () => {
  it.each([
    ["empty", ""],
    ["a prefix alone", "$2b$"],
    ["too short", STORED.slice(0, -1)],
    ["too long", `${STORED}a`],
    ["a cost below 4", STORED.replace("$04$", "$03$")],
    ["a cost above 31", STORED.replace("$04$", "$32$")],
    ["a one-digit cost", "$2b$4$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxciex"],
    ["a cost that is not a number", STORED.replace("$04$", "$0x$")],
    ["no separator after the cost", STORED.replace("$04$", "$04_")],
    ["a character outside the alphabet in the salt", `${STORED.slice(0, 10)}+${STORED.slice(11)}`],
    ["a character outside the alphabet in the digest", `${STORED.slice(0, -1)}=`],
    ["no leading $", STORED.slice(1).padEnd(60, "a")],
    ["non-ASCII", `${STORED.slice(0, 10)}£${STORED.slice(12)}`],
  ])("refuses %s as malformed-hash", (_label, stored) => {
    expect(codeOf(() => verify(STORED_PASSWORD, stored))).toBe("malformed-hash");
    expect(isBcryptHash(stored)).toBe(false);
  });

  it.each([
    ["$2x$", STORED.replace("$2b$", "$2x$")],
    ["$2$", "$2$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie"],
    ["argon2id", "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"],
    ["scrypt", "$scrypt$ln=14,r=8,p=5$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"],
  ])("refuses a %s hash as unsupported-hash", (_label, stored) => {
    expect(codeOf(() => verify(STORED_PASSWORD, stored))).toBe("unsupported-hash");
    expect(isBcryptHash(stored)).toBe(false);
  });

  it("ignores the spare low bits of the last salt and digest characters, as OpenBSD does", () => {
    // `e` and `f` in the last digest position differ only in bits bcrypt drops.
    const sibling = `${STORED.slice(0, -1)}f`;
    expect(isBcryptHash(sibling)).toBe(true);
    expect(verify(STORED_PASSWORD, sibling)).toBe(true);
  });
});

const atCost = (cost: number) => STORED.replace("$04$", `$${String(cost).padStart(2, "0")}$`);

describe("maxCost", () => {
  it("refuses a cost above it before doing any work", () => {
    const started = performance.now();
    expect(codeOf(() => verify(STORED_PASSWORD, atCost(31)))).toBe("unsupported-hash");
    expect(codeOf(() => verify(STORED_PASSWORD, atCost(15)))).toBe("unsupported-hash");
    expect(performance.now() - started).toBeLessThan(50);
  });

  it("computes a cost at it", () => {
    expect(codeOf(() => verify(STORED_PASSWORD, atCost(5), { maxCost: 4 }))).toBe(
      "unsupported-hash",
    );
    expect(verify(STORED_PASSWORD, STORED, { maxCost: 4 })).toBe(true);
  });

  it.each([3, 32, 4.5, Number.NaN, "10"])("refuses maxCost %j", (maxCost) => {
    expect(codeOf(() => verify(STORED_PASSWORD, STORED, { maxCost: maxCost as number }))).toBe(
      "invalid-parameters",
    );
  });
});

describe("arguments", () => {
  it("refuses options that are not an object", () => {
    expect(codeOf(() => verify(STORED_PASSWORD, STORED, null as never))).toBe("invalid-parameters");
  });

  it("refuses a stored value that is not a string", () => {
    expect(codeOf(() => verify(STORED_PASSWORD, 7 as never))).toBe("invalid-parameters");
    expect(isBcryptHash(7)).toBe(false);
  });

  it("refuses a password that is neither a string nor bytes", () => {
    expect(codeOf(() => verify(7 as never, STORED))).toBe("invalid-parameters");
  });

  it("refuses strings with a lone surrogate, which UTF-8 cannot encode", () => {
    expect(codeOf(() => verify("\uD800", STORED))).toBe("invalid-parameters");
    expect(codeOf(() => verify(`${"a".repeat(100)}\uDC00`, STORED))).toBe("invalid-parameters");
  });

  it("names itself in the message", () => {
    expect(() => verify(STORED_PASSWORD, "")).toThrow(
      new BcryptError("malformed-hash", "the stored value is not a bcrypt hash"),
    );
    expect(() => verify(STORED_PASSWORD, "")).toThrow(/^bcrypt: /u);
  });
});
