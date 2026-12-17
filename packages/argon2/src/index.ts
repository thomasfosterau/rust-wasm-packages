/**
 * @copyright Thomas Foster
 *
 * argon2id password hashing for the Cloudflare Workers runtime — a thin
 * wrapper over the RustCrypto `argon2` crate, compiled to
 * `wasm32-unknown-unknown` (see `src/lib.rs`).
 *
 * These functions are exported:
 *
 * - {@link hashPassword} / {@link verifyPassword} — fixed parameters, and
 *   `Promise`-returning to drop straight into password-hashing contracts that
 *   expect async (Better Auth's `emailAndPassword.password.{hash,verify}`, for
 *   one). `verifyPassword` returns `false`, rather than throwing, for a stored
 *   value it cannot or will not check.
 * - {@link hash} / {@link verify} — synchronous, with the variant, costs, salt
 *   and digest length chosen by the caller, an optional secret and associated
 *   data, and a `verify` that tells a wrong password apart from a stored value
 *   it cannot or will not check.
 *
 * {@link deriveKey} returns the raw argon2 output instead of a PHC string, for
 * key derivation.
 *
 * The computation underneath is synchronous either way, which is what makes
 * this viable on workerd — there is no async task pool, and therefore no
 * `Worker` for the runtime to refuse to spawn.
 *
 * The module compiles the wasm once, at module scope, and instantiates it with
 * the wasm-bindgen glue's `initSync`. Compiling is startup work, not
 * per-request: Workers permits synchronous `WebAssembly.Module` construction
 * during startup and forbids it inside a request, so it must stay at the top
 * level and must not be moved into a lazy per-call path. Instantiating the
 * compiled module is allowed anywhere, which is how a trapped instance is
 * replaced.
 *
 * @module argon2
 */

import {
  __reset as resetBindings,
  derive as wasmDerive,
  hash as wasmHash,
  initSync,
  Refusal,
  verify as wasmVerify,
  type InitOutput,
} from "./bindings.generated.js";
import { WASM_BASE64 } from "./wasm.generated.ts";

/**
 * OWASP's second recommended argon2id option, for memory-constrained
 * environments: 19 MiB, 2 iterations, 1 degree of parallelism. Comfortably
 * inside a Workers isolate's memory ceiling.
 *
 * These are encoded into every PHC string, and verification reads the cost
 * parameters from the stored hash rather than from here, so raising them does
 * not invalidate existing hashes.
 */
const MEMORY_KIB = 19_456;
const ITERATIONS = 2;
const PARALLELISM = 1;

/** Salt length in bytes — the PHC/argon2 conventional 16. */
const SALT_BYTES = 16;

/** Digest length in bytes. */
const HASH_BYTES = 32;

/** argon2 needs at least 8 salt bytes; a PHC string carries at most 48. */
const MIN_SALT_BYTES = 8;
const MAX_SALT_BYTES = 48;

/** The digest lengths a PHC string can carry. */
const MIN_HASH_BYTES = 10;
const MAX_HASH_BYTES = 64;

/** argon2 needs 8 KiB per lane; wasm32 linear memory ends below 4 GiB. */
const MIN_MEMORY_KIB_PER_LANE = 8;
const MAX_MEMORY_KIB = 4_194_303;
const MAX_ITERATIONS = 0xffff_ffff;
const MAX_PARALLELISM = 0xff_ffff;

/**
 * What {@link verify} will spend on a stored hash unless told otherwise: twice
 * the largest cost in any profile this package documents (64 MiB of memory,
 * 5 iterations, 4 lanes; see `docs/argon2.md`).
 */
const DEFAULT_MAX_MEMORY_KIB = 131_072;
const DEFAULT_MAX_ITERATIONS = 10;
const DEFAULT_MAX_PARALLELISM = 8;

/**
 * The longest password, in UTF-8 bytes, any function accepts unless told
 * otherwise. Far above any real password (Django and passlib use the same
 * limit), and low enough that a request body cannot grow the module's memory,
 * which never shrinks.
 */
const DEFAULT_MAX_PASSWORD_BYTES = 4096;
const MAX_PASSWORD_BYTES = 0x4000_0000;

/**
 * The longest secret `K` and associated data `X`, in bytes. argon2 caps the
 * associated data at 32; the same cap on the secret fits any pepper.
 */
const MAX_SECRET_BYTES = 32;
const MAX_ASSOCIATED_DATA_BYTES = 32;

/** The key lengths {@link deriveKey} produces; argon2's minimum tag is 4 bytes. */
const MIN_KEY_BYTES = 4;
const MAX_KEY_BYTES = 1024;

/** The salt lengths {@link deriveKey} accepts. */
const MAX_DERIVE_SALT_BYTES = 1024;

/** The argon2 variants. `argon2id` is the one to use unless you know otherwise. */
export type Argon2Variant = "argon2id" | "argon2i" | "argon2d";

/** The argon2 specification's numbering, which the wasm module shares. */
const VARIANT_IDS: Readonly<Record<Argon2Variant, number>> = {
  argon2d: 0,
  argon2i: 1,
  argon2id: 2,
};

/**
 * Why a call failed:
 *
 * - `invalid-parameters` — an argument is the wrong type or out of range.
 * - `malformed-hash` — the stored value is not a PHC string with a salt and a
 *   digest.
 * - `unsupported-hash` — the stored value is a PHC string, but not an argon2
 *   hash that will be verified: an unknown algorithm or version, invalid
 *   parameters, or costs above the limits given to {@link verify}.
 * - `internal` — the computation itself failed, usually because the memory
 *   cost could not be allocated.
 */
export type Argon2ErrorCode =
  | "invalid-parameters"
  | "malformed-hash"
  | "unsupported-hash"
  | "internal";

/** The error {@link hash} and {@link verify} throw; branch on {@link code}. */
export class Argon2Error extends Error {
  override readonly name = "Argon2Error";
  readonly code: Argon2ErrorCode;

  constructor(code: Argon2ErrorCode, message: string, options?: ErrorOptions) {
    super(`argon2: ${message}`, options);
    this.code = code;
  }
}

/** Options for {@link hash}. Every field is optional. */
export interface HashOptions {
  /** Defaults to `"argon2id"`. */
  readonly variant?: Argon2Variant;
  /** Memory cost in KiB, at least 8 per lane. Defaults to 19456 (19 MiB). */
  readonly memoryKiB?: number;
  /** Number of passes. Defaults to 2. */
  readonly iterations?: number;
  /**
   * Number of lanes. Defaults to 1. The lanes are computed one after another
   * on the calling thread, so this changes the digest but not the time taken.
   */
  readonly parallelism?: number;
  /** Digest length in bytes, 10 to 64. Defaults to 32. */
  readonly hashLength?: number;
  /** The salt to use, 8 to 48 bytes. Generated from Web Crypto when absent. */
  readonly salt?: Uint8Array;
  /** Length of the generated salt, 8 to 48 bytes. Defaults to 16. */
  readonly saltLength?: number;
  /** The longest password accepted, in UTF-8 bytes. Defaults to 4096. */
  readonly maxPasswordBytes?: number;
  /**
   * argon2's secret key `K` (RFC 9106 §3.1), up to 32 bytes: a pepper kept
   * out of the database. It is never written into the PHC string, so
   * {@link verify} needs it again. Empty is the same as none.
   */
  readonly secret?: Uint8Array;
  /**
   * argon2's associated data `X`, up to 32 bytes. Written into the PHC string
   * as `data=`, so {@link verify} reads it from there. Empty is the same as
   * none.
   */
  readonly associatedData?: Uint8Array;
}

/** Options for {@link deriveKey}: the salt and key length are required. */
export interface DeriveKeyOptions extends Omit<HashOptions, "hashLength" | "salt" | "saltLength"> {
  /** The salt, 8 to 1024 bytes. Deriving the same key again needs the same salt. */
  readonly salt: Uint8Array;
  /** Key length in bytes, 4 to 1024. */
  readonly length: number;
}

/**
 * Limits on what {@link verify} and {@link verifyPassword} will spend on a
 * stored hash. A hash that asks for more is refused before any memory is
 * reserved.
 */
export interface VerifyOptions {
  /** Defaults to 131072 (128 MiB). */
  readonly maxMemoryKiB?: number;
  /** Defaults to 10. */
  readonly maxIterations?: number;
  /** Defaults to 8. */
  readonly maxParallelism?: number;
  /** The longest password accepted, in UTF-8 bytes. Defaults to 4096. */
  readonly maxPasswordBytes?: number;
  /**
   * The secret the hash was written with ({@link HashOptions.secret}). A hash
   * written with a secret and verified without it, or with another one, is a
   * mismatch: the PHC string cannot say that a secret was used.
   */
  readonly secret?: Uint8Array;
}

// Returns `Uint8Array<ArrayBuffer>` rather than the default
// `Uint8Array<ArrayBufferLike>`: `WebAssembly.Module` takes a `BufferSource`,
// which does not accept a view over a `SharedArrayBuffer`. Allocating the
// backing buffer explicitly is what narrows it.
function decodeBase64(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

/**
 * The compiled argon2 module. Compiled once, here, at module scope: Workers
 * permits synchronous `WebAssembly.Module` construction during startup and
 * forbids it inside a request. Instantiating it, which the glue's `initSync`
 * does with `new WebAssembly.Instance`, is allowed anywhere.
 */
const compiled = new WebAssembly.Module(decodeBase64(WASM_BASE64));

/**
 * Instantiate {@link compiled} through the glue. The glue keeps the instance
 * it calls into in its own module scope; resetting it first makes `initSync`
 * build a new instance rather than return the old one.
 */
function instantiate(): InitOutput {
  resetBindings();
  const exports = initSync({ module: compiled });
  if (!(exports.memory instanceof WebAssembly.Memory)) {
    throw new Argon2Error("internal", "the module does not export the expected ABI");
  }
  return exports;
}

/**
 * The instance every call runs on, created here at module scope. It is
 * `undefined` only after a trap whose replacement could not be created; the
 * next call then tries again before doing anything else.
 */
let instance: InitOutput | undefined = instantiate();

/** The instance to run on, creating one if a trap left none. */
function current(): InitOutput {
  if (instance !== undefined) return instance;
  try {
    instance = instantiate();
  } catch (cause) {
    throw new Argon2Error("internal", "the wasm module could not be instantiated", { cause });
  }
  return instance;
}

/**
 * Twice the default profile's memory cost: a module whose memory has grown
 * past this is released after the call that grew it.
 */
const DEFAULT_HIGH_WATER_MARK_KIB = 2 * MEMORY_KIB;

/** The current high-water mark, in bytes of module memory. */
let highWaterMarkBytes = DEFAULT_HIGH_WATER_MARK_KIB * 1024;

/**
 * Set how far the module's memory may grow before it is given back.
 *
 * WebAssembly memory cannot shrink, so a module that once hashed at 64 MiB
 * keeps 64 MiB. After any call that leaves the memory larger than `kib`, the
 * instance is dropped and its memory wiped, and the next call runs on a fresh,
 * small instance. That costs the next call one instantiation of the already
 * compiled module (see `docs/argon2.md`). The check runs after the result has
 * been copied out, so it never changes what a call returns.
 *
 * Defaults to 38912 KiB, twice the default profile, so the default profile
 * never releases. `undefined` restores the default; `Infinity` never releases.
 *
 * @throws {Argon2Error} `invalid-parameters` unless `kib` is a positive
 * integer, `Infinity` or `undefined`.
 */
export function setMemoryHighWaterMark(kib: number | undefined): void {
  if (kib === Number.POSITIVE_INFINITY) {
    highWaterMarkBytes = kib;
    return;
  }
  highWaterMarkBytes =
    integer("kib", kib ?? DEFAULT_HIGH_WATER_MARK_KIB, 1, Number.MAX_SAFE_INTEGER) * 1024;
}

/**
 * Give the module's memory back now: drop the instance and wipe its memory.
 * The next call instantiates a fresh one. Safe to call at any time; between
 * calls there is nothing in the memory to lose.
 */
export function release(): void {
  if (instance === undefined) return;
  const released = instance;
  instance = undefined;
  new Uint8Array(released.memory.buffer).fill(0);
}

/** Release `wasm` if it is still the live instance and has grown too large. */
function releaseIfGrown(wasm: InitOutput): void {
  if (instance === wasm && wasm.memory.buffer.byteLength > highWaterMarkBytes) release();
}

const encoder = new TextEncoder();

/** What a call into the module produced: its value, or why it refused. */
type Outcome<Value> =
  | { readonly refused: false; readonly value: Value }
  | {
      readonly refused: true;
      /** The refusal, or `undefined` for a number the module should not throw. */
      readonly refusal: Refusal | undefined;
      readonly thrown: number;
    };

/** The numbers the module throws, as the {@link Refusal} each one names. */
const REFUSALS: ReadonlyMap<number, Refusal> = new Map(
  [Refusal.Invalid, Refusal.Unsupported, Refusal.Internal].map((refusal) => [refusal, refusal]),
);

/**
 * Run one call into the module.
 *
 * The glue copies the inputs into module memory, and the module releases them
 * through an allocator that zeroes what it frees; results are copied out
 * before the call returns. Every call runs to completion on the calling
 * thread, so two calls can never interleave inside the module.
 *
 * A refusal crosses the boundary as a thrown {@link Refusal} number and comes
 * back as an {@link Outcome}. The crate is built with `panic = "abort"`, so a
 * failed allocation (a memory cost the runtime cannot provide) traps instead.
 * A trapped instance may have stopped half-way through touching its heap, so
 * it is never used again: the call fails with `internal`, and the next call
 * runs on a fresh instance of the same compiled module.
 *
 * Afterwards, an instance whose memory has grown past the high-water mark is
 * released ({@link setMemoryHighWaterMark}).
 */
function call<Value>(body: () => Value): Outcome<Value> {
  const wasm = current();
  try {
    return { refused: false, value: body() };
  } catch (cause) {
    if (typeof cause === "number") {
      return { refused: true, refusal: REFUSALS.get(cause), thrown: cause };
    }
    // Only a trap can leave the instance half-way through touching its heap.
    const reported = cause instanceof WebAssembly.RuntimeError ? retire(wasm, cause) : cause;
    throw new Argon2Error("internal", "the computation failed", { cause: reported });
  } finally {
    releaseIfGrown(wasm);
  }
}

/**
 * Retire a trapped instance: drop it, wipe its memory, and put a fresh one in
 * its place. Returns the cause to report.
 *
 * The trapped instance is dropped first and unconditionally. If its
 * replacement cannot be created there is no instance at all, rather than a
 * trapped or a wiped one, and the next call tries again.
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

/**
 * The password as bytes, and whether those bytes are a copy made here. A copy
 * is wiped after use; a caller's own `Uint8Array` is theirs to wipe.
 *
 * A password over `maxBytes` is refused before it reaches the module, and so
 * is a string that is not well-formed UTF-16. A
 * string's UTF-16 length is a lower bound on its UTF-8 length, so a huge
 * string is refused without being encoded.
 */
function passwordBytes(
  password: string | Uint8Array,
  maxBytes: number,
): readonly [Uint8Array, boolean] {
  const tooLong = () =>
    new Argon2Error("invalid-parameters", `the password is longer than ${maxBytes} bytes`);
  if (typeof password === "string") {
    if (password.length > maxBytes) throw tooLong();
    // TextEncoder would replace each lone surrogate with U+FFFD, so two
    // different strings would hash alike.
    if (!password.isWellFormed()) {
      throw new Argon2Error(
        "invalid-parameters",
        "the password string has a lone surrogate; pass bytes to hash it as they are",
      );
    }
    const bytes = encoder.encode(password);
    if (bytes.length > maxBytes) {
      bytes.fill(0);
      throw tooLong();
    }
    return [bytes, true];
  }
  if (password instanceof Uint8Array) {
    if (password.length > maxBytes) throw tooLong();
    return [password, false];
  }
  throw new Argon2Error("invalid-parameters", "the password must be a string or a Uint8Array");
}

/** The `maxPasswordBytes` option, checked, or its default. */
function maxPasswordBytes(value: number | undefined): number {
  return integer("maxPasswordBytes", value ?? DEFAULT_MAX_PASSWORD_BYTES, 1, MAX_PASSWORD_BYTES);
}

/** `options`, checked to be an object: `null` is not a way to omit it. */
function optionsObject<Options extends object>(options: Options): Options {
  if (typeof options !== "object" || options === null) {
    throw new Argon2Error("invalid-parameters", "options must be an object when given");
  }
  return options;
}

/** `value`, checked to be an integer in `[min, max]`. */
function integer(name: string, value: number, min: number, max: number): number {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Argon2Error("invalid-parameters", `${name} must be an integer from ${min} to ${max}`);
  }
  return value;
}

/** An optional byte-string option, checked, or empty when absent. */
function bytesOption(name: string, value: Uint8Array | undefined, maxBytes: number): Uint8Array {
  if (value === undefined) return new Uint8Array();
  if (!(value instanceof Uint8Array)) {
    throw new Argon2Error("invalid-parameters", `${name} must be a Uint8Array`);
  }
  integer(`${name} length`, value.length, 0, maxBytes);
  return value;
}

/** The variant and costs shared by {@link hash} and {@link deriveKey}, checked. */
function costs(options: Omit<HashOptions, "hashLength" | "salt" | "saltLength">) {
  const variant = options.variant ?? "argon2id";
  if (!Object.hasOwn(VARIANT_IDS, variant)) {
    throw new Argon2Error("invalid-parameters", "variant must be argon2id, argon2i or argon2d");
  }
  const parallelism = integer(
    "parallelism",
    options.parallelism ?? PARALLELISM,
    1,
    MAX_PARALLELISM,
  );
  return {
    variant: VARIANT_IDS[variant],
    parallelism,
    memoryKiB: integer(
      "memoryKiB",
      options.memoryKiB ?? MEMORY_KIB,
      MIN_MEMORY_KIB_PER_LANE * parallelism,
      MAX_MEMORY_KIB,
    ),
    iterations: integer("iterations", options.iterations ?? ITERATIONS, 1, MAX_ITERATIONS),
    secret: bytesOption("secret", options.secret, MAX_SECRET_BYTES),
    associatedData: bytesOption(
      "associatedData",
      options.associatedData,
      MAX_ASSOCIATED_DATA_BYTES,
    ),
  };
}

/** The salt to hash with: the caller's, or fresh bytes from Web Crypto. */
function resolveSalt(salt: Uint8Array | undefined, saltLength: number | undefined): Uint8Array {
  if (salt === undefined) {
    const length = integer("saltLength", saltLength ?? SALT_BYTES, MIN_SALT_BYTES, MAX_SALT_BYTES);
    return crypto.getRandomValues(new Uint8Array(length));
  }
  if (saltLength !== undefined) {
    throw new Argon2Error("invalid-parameters", "give either salt or saltLength, not both");
  }
  if (!(salt instanceof Uint8Array)) {
    throw new Argon2Error("invalid-parameters", "salt must be a Uint8Array");
  }
  integer("salt length", salt.length, MIN_SALT_BYTES, MAX_SALT_BYTES);
  return salt;
}

/**
 * Hash a password into a self-describing argon2 PHC string
 * (`$argon2id$v=19$m=…,t=…,p=…$<salt>$<hash>`), choosing the variant, the
 * costs, the salt and the digest length. With no options it produces exactly
 * what {@link hashPassword} does.
 *
 * Synchronous: the work happens on the calling thread, and takes as long as
 * the costs say. A `Uint8Array` password is hashed as given and left for the
 * caller to wipe; a `string` cannot be wiped at all.
 *
 * @throws {Argon2Error} `invalid-parameters` for an argument that is the
 * wrong type or out of range, checked before any work is done; `internal`
 * when the memory cost cannot be allocated.
 */
export function hash(password: string | Uint8Array, options: HashOptions = {}): string {
  optionsObject(options);
  const { variant, parallelism, memoryKiB, iterations, secret, associatedData } = costs(options);
  const hashLength = integer(
    "hashLength",
    options.hashLength ?? HASH_BYTES,
    MIN_HASH_BYTES,
    MAX_HASH_BYTES,
  );
  const salt = resolveSalt(options.salt, options.saltLength);
  const [bytes, owned] = passwordBytes(password, maxPasswordBytes(options.maxPasswordBytes));

  try {
    const outcome = call(() =>
      wasmHash(
        bytes,
        salt,
        secret,
        associatedData,
        variant,
        memoryKiB,
        iterations,
        parallelism,
        hashLength,
      ),
    );
    if (!outcome.refused) return outcome.value;
    // The arguments were checked above, so the module refusing them means
    // this wrapper and the module disagree about what is valid.
    throw new Argon2Error(
      outcome.refusal === Refusal.Internal ? "internal" : "invalid-parameters",
      `the module refused to hash (refusal ${outcome.thrown})`,
    );
  } finally {
    if (owned) bytes.fill(0);
  }
}

/**
 * Verify a password against a stored argon2 PHC string of any variant.
 *
 * Returns `true` for a match and `false` for a wrong password, and throws for
 * everything else, so a caller can tell "wrong password" from "this stored
 * value cannot be checked".
 *
 * The cost parameters come from the stored hash, which may be hostile or
 * corrupt, so they are capped: a hash asking for more than
 * {@link VerifyOptions} allows is refused before any memory is reserved.
 *
 * @throws {Argon2Error} `malformed-hash` when the stored value is not a PHC
 * string with a salt and a digest; `unsupported-hash` when it is one but is
 * not an argon2 hash within the limits; `invalid-parameters` for an argument
 * of the wrong type or range; `internal` when the computation fails.
 */
export function verify(
  password: string | Uint8Array,
  stored: string,
  options: VerifyOptions = {},
): boolean {
  if (typeof stored !== "string") {
    throw new Argon2Error("invalid-parameters", "the stored hash must be a string");
  }
  return verifyWithin(password, stored, verifyLimits(options));
}

/**
 * Derive raw key material from a password: the argon2 tag itself, rather
 * than a PHC string, for an encryption key or another key derivation. The
 * salt and key length are required, since deriving the same key again needs
 * both; the other options are {@link hash}'s, with the same defaults.
 *
 * Synchronous, like {@link hash}. The returned bytes are the caller's to wipe.
 *
 * @throws {Argon2Error} `invalid-parameters` for an argument that is the
 * wrong type or out of range, checked before any work is done; `internal`
 * when the memory cost cannot be allocated.
 */
export function deriveKey(password: string | Uint8Array, options: DeriveKeyOptions): Uint8Array {
  optionsObject(options);
  const { variant, parallelism, memoryKiB, iterations, secret, associatedData } = costs(options);
  const length = integer("length", options.length, MIN_KEY_BYTES, MAX_KEY_BYTES);
  if (!(options.salt instanceof Uint8Array)) {
    throw new Argon2Error("invalid-parameters", "salt must be a Uint8Array");
  }
  integer("salt length", options.salt.length, MIN_SALT_BYTES, MAX_DERIVE_SALT_BYTES);
  const [bytes, owned] = passwordBytes(password, maxPasswordBytes(options.maxPasswordBytes));

  try {
    const outcome = call(() =>
      wasmDerive(
        bytes,
        options.salt,
        secret,
        associatedData,
        variant,
        memoryKiB,
        iterations,
        parallelism,
        length,
      ),
    );
    if (!outcome.refused) return outcome.value;
    throw new Argon2Error(
      outcome.refusal === Refusal.Internal ? "internal" : "invalid-parameters",
      `the module refused to derive a key (refusal ${outcome.thrown})`,
    );
  } finally {
    if (owned) bytes.fill(0);
  }
}

/** {@link VerifyOptions}, checked, with every default filled in. */
interface VerifyLimits {
  readonly maxMemoryKiB: number;
  readonly maxIterations: number;
  readonly maxParallelism: number;
  readonly maxPasswordBytes: number;
  readonly secret: Uint8Array;
}

function verifyLimits(options: VerifyOptions): VerifyLimits {
  optionsObject(options);
  return {
    maxMemoryKiB: integer(
      "maxMemoryKiB",
      options.maxMemoryKiB ?? DEFAULT_MAX_MEMORY_KIB,
      1,
      MAX_MEMORY_KIB,
    ),
    maxIterations: integer(
      "maxIterations",
      options.maxIterations ?? DEFAULT_MAX_ITERATIONS,
      1,
      MAX_ITERATIONS,
    ),
    maxParallelism: integer(
      "maxParallelism",
      options.maxParallelism ?? DEFAULT_MAX_PARALLELISM,
      1,
      MAX_PARALLELISM,
    ),
    maxPasswordBytes: maxPasswordBytes(options.maxPasswordBytes),
    secret: bytesOption("secret", options.secret, MAX_SECRET_BYTES),
  };
}

function verifyWithin(
  password: string | Uint8Array,
  stored: string,
  limits: VerifyLimits,
): boolean {
  const [bytes, owned] = passwordBytes(password, limits.maxPasswordBytes);

  let outcome: Outcome<boolean>;
  try {
    outcome = call(() =>
      wasmVerify(
        bytes,
        stored,
        limits.secret,
        limits.maxMemoryKiB,
        limits.maxIterations,
        limits.maxParallelism,
      ),
    );
  } finally {
    if (owned) bytes.fill(0);
  }

  if (!outcome.refused) return outcome.value;
  switch (outcome.refusal) {
    case Refusal.Invalid:
      throw new Argon2Error("malformed-hash", "the stored value is not a PHC string");
    case Refusal.Unsupported:
      throw new Argon2Error(
        "unsupported-hash",
        "the stored value is not an argon2 hash within the allowed limits",
      );
    default:
      throw new Argon2Error("internal", `the module refused to verify (refusal ${outcome.thrown})`);
  }
}

/**
 * Hash a plaintext password into a self-describing argon2id PHC string
 * (`$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`).
 *
 * Rejects with `invalid-parameters` for a password over 4096 UTF-8 bytes; use
 * {@link hash} with `maxPasswordBytes` for longer ones.
 *
 * The salt comes from Web Crypto rather than the wasm module — keeping
 * `getrandom` out of the Rust build is what lets it target
 * `wasm32-unknown-unknown` with no syscall surface at all.
 */
export async function hashPassword(password: string): Promise<string> {
  const [bytes] = passwordBytes(password, DEFAULT_MAX_PASSWORD_BYTES);
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  try {
    const outcome = call(() =>
      wasmHash(
        bytes,
        salt,
        new Uint8Array(),
        new Uint8Array(),
        VARIANT_IDS.argon2id,
        MEMORY_KIB,
        ITERATIONS,
        PARALLELISM,
        HASH_BYTES,
      ),
    );
    if (!outcome.refused) return outcome.value;
    throw new Argon2Error("internal", `the module refused to hash (refusal ${outcome.thrown})`);
  } finally {
    bytes.fill(0);
  }
}

/**
 * Verify a plaintext password against a stored argon2 PHC string.
 *
 * Returns `false`, rather than throwing, for anything but a match: a wrong
 * password, a malformed or foreign stored value (a legacy `pbkdf2-sha256$…`
 * hash, or corrupt data), a stored hash whose costs exceed the
 * {@link VerifyOptions} limits (the same defaults as {@link verify}), and a
 * password over `maxPasswordBytes`. A bad row fails verification instead of
 * failing the request, and a hostile one costs nothing.
 *
 * It rejects only for invalid `options`, and with `internal` when the
 * computation itself fails. Where the reason for a failure matters, use
 * {@link verify}.
 */
export async function verifyPassword(
  { hash: stored, password }: { hash: string; password: string },
  options: VerifyOptions = {},
): Promise<boolean> {
  const limits = verifyLimits(options);
  try {
    return verifyWithin(password, stored, limits);
  } catch (error) {
    if (error instanceof Argon2Error && error.code !== "internal") return false;
    throw error;
  }
}
