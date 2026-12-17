/**
 * Property tests: `verify` agrees with bcryptjs, a reference implementation,
 * over random passwords and salts at the cheapest cost.
 *
 * @module tests/properties
 */

import * as bcryptjs from "bcryptjs";
import * as fc from "fast-check";
import { describe, expect, it } from "vite-plus/test";
import { BcryptError, verify } from "../src/index.ts";

const encoder = new TextEncoder();
const prefix = fc.constantFrom("$2a$", "$2b$", "$2y$");
/** Long enough to cross the 72-byte limit, so some pairs agree only up to it. */
const password = fc.string({ unit: "grapheme", maxLength: 40 });

describe("against bcryptjs", () => {
  it("verifies what bcryptjs wrote, and only the passwords that share its first 72 bytes", () => {
    fc.assert(
      fc.property(password, password, prefix, (written, other, version) => {
        const stored = version + bcryptjs.hashSync(written, 4).slice(4);
        expect(verify(written, stored)).toBe(true);
        const same =
          encoder.encode(written).subarray(0, 72).join() ===
          encoder.encode(other).subarray(0, 72).join();
        expect(verify(other, stored)).toBe(same);
        expect(verify(other, stored)).toBe(bcryptjs.compareSync(other, stored));
      }),
      { numRuns: 60 },
    );
  });

  it("verifies a password that shares a stored one's first 72 bytes", () => {
    fc.assert(
      fc.property(fc.string({ minLength: 72, maxLength: 90 }), password, (long, tail) => {
        const stored = bcryptjs.hashSync(long, 4);
        expect(verify(long.slice(0, 72) + tail, stored)).toBe(true);
      }),
      { numRuns: 20 },
    );
  });

  it("never throws anything but a typed BcryptError, and never crashes the module", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 70 }), (stored) => {
        let thrown: unknown;
        try {
          verify("password", stored);
        } catch (error) {
          thrown = error;
        }
        const typed = thrown instanceof BcryptError && thrown.code !== "internal";
        expect(thrown === undefined || typed).toBe(true);
      }),
      { numRuns: 500 },
    );
  });
});
