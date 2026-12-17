/**
 * @copyright Thomas Foster
 *
 * bcrypt verification for the Cloudflare Workers runtime — the `bcrypt`
 * crate's raw bcrypt, compiled to `wasm32-unknown-unknown` (see
 * `src/lib.rs`), behind one function: {@link verify} checks a password against
 * a stored `$2a$`, `$2b$` or `$2y$` hash. It exists to accept passwords
 * imported from older systems so they can be rehashed with something better
 * on the user's next sign-in; it does not write bcrypt hashes.
 *
 * Everything is synchronous and runs on the calling thread, which is what
 * makes it viable on workerd. The wasm is compiled once, at module scope:
 * Workers permits synchronous `WebAssembly.Module` construction during
 * startup and forbids it inside a request.
 *
 * @module bcrypt
 */

import {
  __reset as resetBindings,
  initSync,
  Refusal,
  verify as wasmVerify,
  type InitOutput,
} from "./bindings.generated.js";
import { WASM_BASE64 } from "./wasm.generated.ts";

/** bcrypt's own range of cost factors (`2^cost` rounds). */
const MIN_COST = 4;
const MAX_COST = 31;

/**
 * The highest cost {@link verify} computes unless told otherwise: two above
 * the common 10–12, so each step up doubles the work of the last.
 */
const DEFAULT_MAX_COST = 14;

/** The most password bytes bcrypt reads. */
const KEY_BYTES = 72;

/**
 * Why a call failed:
 *
 * - `invalid-parameters` — an argument is the wrong type or out of range.
 * - `malformed-hash` — the stored value is not a bcrypt hash: the wrong
 *   length, a cost that is not two digits from 04 to 31, or a character
 *   outside bcrypt's base64 alphabet.
 * - `unsupported-hash` — the stored value is not a `$2a$`, `$2b$` or `$2y$`
 *   hash (another algorithm, or `$2x$`), or its cost is above `maxCost`.
 * - `internal` — the computation itself failed.
 */
export type BcryptErrorCode =
  | "invalid-parameters"
  | "malformed-hash"
  | "unsupported-hash"
  | "internal";

/** The error {@link verify} throws; branch on {@link code}. */
export class BcryptError extends Error {
  override readonly name = "BcryptError";
  readonly code: BcryptErrorCode;

  constructor(code: BcryptErrorCode, message: string, options?: ErrorOptions) {
    super(`bcrypt: ${message}`, options);
    this.code = code;
  }
}

/** Options for {@link verify}. */
export interface VerifyOptions {
  /**
   * The highest cost factor to compute, from 4 to 31. A stored hash above it
   * is refused with `unsupported-hash` before any work is done, so a hostile
   * stored value cannot stall a request. Each step doubles the work.
   *
   * Defaults to 14.
   */
  readonly maxCost?: number;
}

// Returns `Uint8Array<ArrayBuffer>` rather than the default
// `Uint8Array<ArrayBufferLike>`: `WebAssembly.Module` takes a `BufferSource`,
// which does not accept a view over a `SharedArrayBuffer`.
function decodeBase64(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

/** The compiled module, compiled once at module scope. */
const compiled = new WebAssembly.Module(decodeBase64(WASM_BASE64));

/**
 * Instantiate {@link compiled} through the glue, which keeps the instance it
 * calls into in its own module scope; resetting it first makes `initSync`
 * build a new instance rather than return the old one.
 */
function instantiate(): InitOutput {
  resetBindings();
  const exports = initSync({ module: compiled });
  if (!(exports.memory instanceof WebAssembly.Memory)) {
    throw new BcryptError("internal", "the module does not export the expected ABI");
  }
  return exports;
}

/**
 * The instance every call runs on. `undefined` only after a trap whose
 * replacement could not be created; the next call then tries again.
 */
let instance: InitOutput | undefined = instantiate();

/** The instance to run on, creating one if a trap left none. */
function current(): InitOutput {
  if (instance !== undefined) return instance;
  try {
    instance = instantiate();
  } catch (cause) {
    throw new BcryptError("internal", "the wasm module could not be instantiated", { cause });
  }
  return instance;
}

/**
 * Retire a trapped instance: drop it, wipe its memory, and put a fresh one in
 * its place. Returns the cause to report.
 */
function retire(trapped: InitOutput, cause: unknown): unknown {
  instance = undefined;
  new Uint8Array(trapped.memory.buffer).fill(0);
  try {
    instance = instantiate();
  } catch (replacementCause) {
    return new AggregateError([cause, replacementCause], "the trapped instance was not replaced");
  }
  return cause;
}

const encoder = new TextEncoder();

/**
 * The bytes bcrypt reads of `password`: its first 72 UTF-8 bytes, in a copy
 * made here, which the caller wipes.
 *
 * A string is encoded only as far as it needs to be. Its first 72 UTF-16 code
 * units encode to at least 72 bytes, and one more unit keeps a surrogate pair
 * at the boundary whole.
 */
function passwordBytes(password: string | Uint8Array): Uint8Array {
  if (typeof password === "string") {
    // TextEncoder would replace each lone surrogate with U+FFFD, so two
    // different strings would verify alike.
    if (!password.isWellFormed()) {
      throw new BcryptError(
        "invalid-parameters",
        "the password string has a lone surrogate; pass bytes to use it as it is",
      );
    }
    const encoded = encoder.encode(password.slice(0, KEY_BYTES + 1));
    const bytes = encoded.slice(0, KEY_BYTES);
    encoded.fill(0);
    return bytes;
  }
  if (password instanceof Uint8Array) return password.slice(0, KEY_BYTES);
  throw new BcryptError("invalid-parameters", "the password must be a string or a Uint8Array");
}

/** The `maxCost` option, checked, or its default. */
function maxCost(options: VerifyOptions): number {
  if (typeof options !== "object" || options === null) {
    throw new BcryptError("invalid-parameters", "options must be an object");
  }
  const value = options.maxCost ?? DEFAULT_MAX_COST;
  if (!Number.isInteger(value) || value < MIN_COST || value > MAX_COST) {
    throw new BcryptError(
      "invalid-parameters",
      `maxCost must be an integer from ${MIN_COST} to ${MAX_COST}`,
    );
  }
  return value;
}

/**
 * Check a password against a stored `$2a$`, `$2b$` or `$2y$` bcrypt hash.
 *
 * Only the first 72 bytes of the password count, as in every bcrypt: a
 * password that agrees with the right one on its first 72 UTF-8 bytes
 * verifies. A string is encoded as UTF-8; to check bytes some other encoder
 * produced, pass a `Uint8Array`. The comparison is constant-time.
 *
 * A wrong password returns `false`. A stored value that cannot be checked
 * throws.
 *
 * @throws {BcryptError} `invalid-parameters` for a bad argument;
 * `malformed-hash` when `stored` is not a bcrypt hash; `unsupported-hash` for
 * another kind of hash, or a cost above `maxCost`; `internal` when the
 * computation fails.
 */
export function verify(
  password: string | Uint8Array,
  stored: string,
  options: VerifyOptions = {},
): boolean {
  const limit = maxCost(options);
  if (typeof stored !== "string") {
    throw new BcryptError("invalid-parameters", "the stored hash must be a string");
  }
  const bytes = passwordBytes(password);
  const wasm = current();
  try {
    return wasmVerify(bytes, stored, limit);
  } catch (cause) {
    if (cause === Refusal.Invalid) {
      throw new BcryptError("malformed-hash", "the stored value is not a bcrypt hash");
    }
    if (cause === Refusal.Unsupported) {
      throw new BcryptError(
        "unsupported-hash",
        "the stored value is not a $2a$, $2b$ or $2y$ hash at or below maxCost",
      );
    }
    // Only a trap can leave the instance half-way through touching its heap.
    const reported = cause instanceof WebAssembly.RuntimeError ? retire(wasm, cause) : cause;
    throw new BcryptError("internal", "the computation failed", { cause: reported });
  } finally {
    bytes.fill(0);
  }
}

/**
 * Whether `value` looks like a hash {@link verify} accepts: `$2a$`, `$2b$` or
 * `$2y$`, a two-digit cost from 04 to 31, and 53 characters of bcrypt base64.
 * A cheap check, for routing a stored value to the right verifier and
 * deciding it needs rehashing; it does no work and never throws.
 */
export function isBcryptHash(value: unknown): value is string {
  return typeof value === "string" && BCRYPT_HASH.test(value);
}

const BCRYPT_HASH = /^\$2[aby]\$(?:0[4-9]|[12]\d|3[01])\$[./A-Za-z0-9]{53}$/u;
