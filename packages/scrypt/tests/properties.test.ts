/**
 * Property tests over the parameter space, with `node:crypto.scryptSync` as
 * an independent oracle. Costs stay small so each property runs in well under
 * a second.
 *
 * @module tests/properties
 */

import { scryptSync } from "node:crypto";
import * as fc from "fast-check";
import { describe, expect, it } from "vite-plus/test";
import { hash, scrypt, verify } from "../src/index.ts";

const costs = fc.record({
  ln: fc.integer({ min: 1, max: 8 }),
  r: fc.integer({ min: 1, max: 8 }),
  p: fc.integer({ min: 1, max: 4 }),
});

describe("properties", () => {
  it("derives what node:crypto derives, for any inputs and small costs", () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ maxLength: 64 }),
        fc.uint8Array({ maxLength: 64 }),
        costs,
        fc.integer({ min: 1, max: 200 }),
        (password, salt, { ln, r, p }, length) => {
          const options = { N: 2 ** ln, r, p };
          const expected = scryptSync(password, salt, length, options);
          expect(Buffer.from(scrypt(password, salt, { ...options, length }))).toEqual(expected);
        },
      ),
      { numRuns: 60 },
    );
  });

  it("verifies what it hashed, and nothing else", () => {
    fc.assert(
      fc.property(
        fc.string({ unit: "grapheme", maxLength: 40 }),
        fc.string({ unit: "grapheme", maxLength: 40 }),
        costs,
        fc.integer({ min: 10, max: 64 }),
        (password, other, { ln, r, p }, length) => {
          const stored = hash(password, { ln, r, p, length });
          expect(verify(password, stored)).toBe(true);
          expect(verify(other, stored)).toBe(other === password);
        },
      ),
      { numRuns: 60 },
    );
  });
});
