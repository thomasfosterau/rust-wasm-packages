/**
 * Property tests over the parameter space, with Node's own argon2
 * (`crypto.argon2Sync`, Node 24.7+) as an independent oracle. Costs stay tiny
 * so each property runs in well under a second.
 *
 * @module tests/properties
 */

import * as crypto from "node:crypto";
import * as fc from "fast-check";
import { describe, expect, it } from "vite-plus/test";
import { Argon2Error, deriveKey, hash, verify, verifyPassword } from "../src/index.ts";

const CHEAPEST = { memoryKiB: 8, iterations: 1 } as const;
const argon2Sync = (crypto as Partial<typeof crypto>).argon2Sync;

/** What `run` returned, or the code of the `Argon2Error` it threw. */
function attempt<Value>(run: () => Value): Value | string {
  try {
    return run();
  } catch (error) {
    if (error instanceof Argon2Error) return error.code;
    throw error;
  }
}

const unpadded = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64").replace(/=+$/, "");

/** A PHC string's salt and digest, decoded, and everything before them. */
function parts(phc: string): { head: string; salt: Uint8Array; digest: Uint8Array } {
  const fields = phc.split("$");
  return {
    head: fields.slice(0, -2).join("$"),
    salt: new Uint8Array(Buffer.from(fields.at(-2)!, "base64")),
    digest: new Uint8Array(Buffer.from(fields.at(-1)!, "base64")),
  };
}

const params = fc.record({
  variant: fc.constantFrom("argon2d", "argon2i", "argon2id"),
  parallelism: fc.integer({ min: 1, max: 4 }),
  iterations: fc.integer({ min: 1, max: 3 }),
  hashLength: fc.integer({ min: 10, max: 64 }),
  salt: fc.uint8Array({ minLength: 8, maxLength: 48 }),
  password: fc.uint8Array({ maxLength: 256 }),
  secret: fc.uint8Array({ maxLength: 32 }),
  associatedData: fc.uint8Array({ maxLength: 32 }),
  // At least 8 KiB per lane for the most lanes generated.
  memoryKiB: fc.integer({ min: 32, max: 256 }),
});

/** Every UTF-16 code unit, lone surrogates included. */
const anyUnits = fc.string({
  unit: fc.integer({ min: 0, max: 0xffff }).map((code) => String.fromCharCode(code)),
  maxLength: 8,
});

describe.skipIf(argon2Sync === undefined)("agreement with node:crypto's argon2", () => {
  it("writes and derives what Node computes, at any small cost", () => {
    fc.assert(
      fc.property(params, (p) => {
        const options = {
          variant: p.variant,
          memoryKiB: p.memoryKiB,
          iterations: p.iterations,
          parallelism: p.parallelism,
          salt: p.salt,
          secret: p.secret,
          associatedData: p.associatedData,
        };
        const phc = hash(p.password, { ...options, hashLength: p.hashLength });
        const expected = argon2Sync!(p.variant, {
          message: p.password,
          nonce: p.salt,
          parallelism: p.parallelism,
          tagLength: p.hashLength,
          memory: p.memoryKiB,
          passes: p.iterations,
          secret: p.secret,
          associatedData: p.associatedData,
        });
        expect(phc.split("$").at(-1)).toBe(unpadded(expected));
        expect(verify(p.password, phc, { secret: p.secret })).toBe(true);
        expect(unpadded(deriveKey(p.password, { ...options, length: p.hashLength }))).toBe(
          unpadded(expected),
        );
      }),
      { numRuns: 200 },
    );
  });
});

describe("verify against hash", () => {
  it("matches exactly the same bytes", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 32 }), fc.uint8Array({ maxLength: 32 }), (a, b) => {
        expect(verify(a, hash(b, CHEAPEST))).toBe(Buffer.from(a).equals(Buffer.from(b)));
      }),
    );
  });

  it("matches exactly the same string, and refuses strings with a lone surrogate", () => {
    fc.assert(
      fc.property(anyUnits, anyUnits, (a, b) => {
        const expected = a.isWellFormed() && b.isWellFormed() ? a === b : "invalid-parameters";
        expect(attempt(() => verify(a, hash(b, CHEAPEST)))).toBe(expected);
      }),
    );
  });

  it("hashes a well-formed string as its UTF-8 bytes", () => {
    const salt = new Uint8Array(16).fill(1);
    fc.assert(
      fc.property(fc.string({ unit: "grapheme", maxLength: 16 }), (password) => {
        expect(hash(password, { ...CHEAPEST, salt })).toBe(
          hash(new TextEncoder().encode(password), { ...CHEAPEST, salt }),
        );
      }),
    );
  });

  it("fails after any one byte of the salt or digest changes", () => {
    const stored = hash("correct horse", CHEAPEST);
    fc.assert(
      fc.property(
        fc.boolean(),
        fc.nat(),
        fc.integer({ min: 1, max: 255 }),
        (inSalt, position, delta) => {
          const { head, salt, digest } = parts(stored);
          const changed = inSalt ? salt : digest;
          const index = position % changed.length;
          changed[index] = (changed[index]! + delta) % 256;
          const tampered = [head, unpadded(salt), unpadded(digest)].join("$");
          expect(verify("correct horse", tampered)).toBe(false);
        },
      ),
    );
  });
});

describe("verify on hostile stored values", () => {
  it("returns a boolean or throws an Argon2Error for any string", () => {
    fc.assert(
      fc.property(fc.oneof(fc.string(), fc.string({ unit: "binary" })), (stored) => {
        // `attempt` rethrows anything but an Argon2Error, failing the property.
        expect(["boolean", "string"]).toContain(typeof attempt(() => verify("pw", stored)));
      }),
      { numRuns: 500 },
    );
  });

  it("refuses any cost above the limits before doing the work", () => {
    const salt = unpadded(new Uint8Array(16).fill(2));
    const digest = unpadded(new Uint8Array(32).fill(3));
    fc.assert(
      fc.property(
        fc.integer({ min: 8, max: 0xffff_ffff }),
        fc.integer({ min: 1, max: 0xffff_ffff }),
        fc.integer({ min: 1, max: 0xff_ffff }),
        (m, t, p) => {
          fc.pre(m > 131_072 || t > 10 || p > 8);
          const stored = ["", "argon2id", "v=19", `m=${m},t=${t},p=${p}`, salt, digest].join("$");
          expect(() => verify("pw", stored)).toThrow(
            expect.objectContaining({ code: "unsupported-hash" }),
          );
        },
      ),
    );
  });
});

describe("a lone surrogate", () => {
  it("would otherwise hash as U+FFFD, so verifyPassword returns false for it", async () => {
    const stored = hash("\uFFFD");
    await expect(verifyPassword({ hash: stored, password: "\uD800" })).resolves.toBe(false);
    expect(verify("\uFFFD", stored)).toBe(true);
  });
});
