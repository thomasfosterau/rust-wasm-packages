/**
 * @copyright Thomas Foster
 *
 * scrypt (RFC 7914) for the Cloudflare Workers runtime — a thin wrapper over
 * the RustCrypto `scrypt` crate, compiled to `wasm32-unknown-unknown` (see
 * `src/lib.rs`). Web Crypto has no scrypt, and Workers has `node:crypto`'s
 * only under `nodejs_compat`.
 *
 * - {@link scrypt} derives raw bytes, byte for byte what
 *   `node:crypto.scryptSync` gives for the same inputs.
 * - {@link hash} / {@link verify} write and check self-describing PHC strings
 *   (`$scrypt$ln=…,r=…,p=…$<salt>$<hash>`), and `verify` refuses a stored hash
 *   whose costs are above its limits before reserving any memory.
 *
 * Everything is synchronous and runs on the calling thread, which is what
 * makes it viable on workerd.
 *
 * The module compiles the wasm once, at module scope, and instantiates it with
 * the wasm-bindgen glue's `initSync`. Workers permits synchronous
 * `WebAssembly.Module` construction during startup and forbids it inside a
 * request, so the compile must stay at the top level. Instantiating the
 * compiled module is allowed anywhere, which is how a trapped instance is
 * replaced.
 *
 * @module scrypt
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
 * The default cost: OWASP's 16 MiB scrypt row, `N = 2^14`, `r = 8`, `p = 5`.
 * OWASP lists it as equivalent to its 128 MiB first choice (`N = 2^17`,
 * `p = 1`), trading memory for passes; 128 MiB does not fit beside anything
 * else in a Workers isolate's 128 MB.
 *
 * These are encoded into every PHC string, and verification reads the costs
 * from the stored hash, so changing them does not invalidate existing hashes.
 */
const LOG_N = 14;
const BLOCK_SIZE = 8;
const PARALLELISM = 5;

/** Salt length in bytes. */
const SALT_BYTES = 16;

/** Digest length in bytes. */
const HASH_BYTES = 32;

/** The salt and digest lengths a PHC string can carry. */
const MIN_SALT_BYTES = 8;
const MAX_SALT_BYTES = 48;
const MIN_HASH_BYTES = 10;
const MAX_HASH_BYTES = 64;

/**
 * The cost ranges: `N` from 2 to 2^31, and `r·p` under 2^30 (RFC 7914 §2).
 * wasm32 linear memory ends below 4 GiB, which `memory` enforces.
 */
const MIN_LOG_N = 1;
const MAX_LOG_N = 31;
const MAX_RP = 0x3fff_ffff;
const MAX_MEMORY_KIB = 4_194_303;

/**
 * What {@link verify} will spend on a stored hash unless told otherwise: room
 * for OWASP's 128 MiB row twice over, at most `N = 2^20`, `r = 32` and
 * `p = 16`.
 */
const DEFAULT_MAX_MEMORY_KIB = 262_144;
const DEFAULT_MAX_LOG_N = 20;
const DEFAULT_MAX_BLOCK_SIZE = 32;
const DEFAULT_MAX_PARALLELISM = 16;

/**
 * The longest password, in UTF-8 bytes, any function accepts unless told
 * otherwise: far above any real password, and low enough that a request body
 * cannot grow the module's memory, which never shrinks.
 */
const DEFAULT_MAX_PASSWORD_BYTES = 4096;
const MAX_PASSWORD_BYTES = 0x4000_0000;

/** The key and salt lengths {@link scrypt} accepts. */
const MIN_KEY_BYTES = 1;
const MAX_KEY_BYTES = 1024;
const MAX_DERIVE_SALT_BYTES = 1024;

/**
 * Why a call failed:
 *
 * - `invalid-parameters` — an argument is the wrong type or out of range.
 * - `malformed-hash` — the stored value is not a PHC string with a salt and a
 *   digest.
 * - `unsupported-hash` — the stored value is a PHC string, but not a scrypt
 *   hash that will be verified: another algorithm, invalid parameters, or
 *   costs above the limits given to {@link verify}.
 * - `internal` — the computation itself failed, usually because the memory
 *   cost could not be allocated.
 */
export type ScryptErrorCode =
  | "invalid-parameters"
  | "malformed-hash"
  | "unsupported-hash"
  | "internal";

/** The error every function here throws; branch on {@link code}. */
export class ScryptError extends Error {
  override readonly name = "ScryptError";
  readonly code: ScryptErrorCode;

  constructor(code: ScryptErrorCode, message: string, options?: ErrorOptions) {
    super(`scrypt: ${message}`, options);
    this.code = code;
  }
}

/** The costs of {@link scrypt}, in `node:crypto`'s names. */
export interface ScryptOptions {
  /** The CPU and memory cost, a power of two from 2 to 2^31. */
  readonly N: number;
  /** The block size. `r·p` must be under 2^30. */
  readonly r: number;
  /** The parallelism, run one lane after another on the calling thread. */
  readonly p: number;
  /** Output length in bytes, 1 to 1024. */
  readonly length: number;
  /** The longest password accepted, in UTF-8 bytes. Defaults to 4096. */
  readonly maxPasswordBytes?: number;
}

/** Options for {@link hash}. Every field is optional. */
export interface HashOptions {
  /** log2 of `N`, 1 to 31. Defaults to 14. */
  readonly ln?: number;
  /** The block size. Defaults to 8. */
  readonly r?: number;
  /** The parallelism. Defaults to 5. */
  readonly p?: number;
  /** Digest length in bytes, 10 to 64. Defaults to 32. */
  readonly length?: number;
  /** The salt to use, 8 to 48 bytes. Generated from Web Crypto when absent. */
  readonly salt?: Uint8Array;
  /** Length of the generated salt, 8 to 48 bytes. Defaults to 16. */
  readonly saltLength?: number;
  /** The longest password accepted, in UTF-8 bytes. Defaults to 4096. */
  readonly maxPasswordBytes?: number;
}

/**
 * Limits on what {@link verify} will spend on a stored hash. A hash that asks
 * for more is refused before any memory is reserved.
 */
export interface VerifyOptions {
  /**
   * The most memory, `128·r·(N + p)` bytes, in KiB. Defaults to 262144
   * (256 MiB).
   */
  readonly maxMemoryKiB?: number;
  /** The largest log2 of `N`. Defaults to 20. */
  readonly maxLn?: number;
  /** The largest block size `r`. Defaults to 32. */
  readonly maxR?: number;
  /** The largest parallelism `p`. Defaults to 16. */
  readonly maxP?: number;
  /** The longest password accepted, in UTF-8 bytes. Defaults to 4096. */
  readonly maxPasswordBytes?: number;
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
 * The compiled scrypt module. Compiled once, here, at module scope: Workers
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
    throw new ScryptError("internal", "the module does not export the expected ABI");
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
    throw new ScryptError("internal", "the wasm module could not be instantiated", { cause });
  }
  return instance;
}

/**
 * 64 MiB: a module whose memory has grown past this is released after the
 * call that grew it. Four times the default profile, so neither it nor Better
 * Auth's 32 MiB profile ever releases.
 */
const DEFAULT_HIGH_WATER_MARK_KIB = 65_536;

/** The current high-water mark, in bytes of module memory. */
let highWaterMarkBytes = DEFAULT_HIGH_WATER_MARK_KIB * 1024;

/**
 * Set how far the module's memory may grow before it is given back.
 *
 * WebAssembly memory cannot shrink, so a module that once hashed at 128 MiB
 * keeps 128 MiB. After any call that leaves the memory larger than `kib`, the
 * instance is dropped and its memory wiped, and the next call runs on a fresh,
 * small instance. That costs the next call one instantiation of the already
 * compiled module (see `docs/scrypt.md`). The check runs after the result has
 * been copied out, so it never changes what a call returns.
 *
 * Defaults to 65536 KiB (64 MiB). `undefined` restores the default; `Infinity` never releases.
 *
 * @throws {ScryptError} `invalid-parameters` unless `kib` is a positive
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
    throw new ScryptError("internal", "the computation failed", { cause: reported });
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

/** `value` as UTF-8 bytes, refusing a string that is not well-formed UTF-16. */
function stringBytes(name: string, value: string): Uint8Array {
  // TextEncoder would replace each lone surrogate with U+FFFD, so two
  // different strings would derive alike.
  if (!value.isWellFormed()) {
    throw new ScryptError(
      "invalid-parameters",
      `the ${name} string has a lone surrogate; pass bytes to use it as it is`,
    );
  }
  return encoder.encode(value);
}

/**
 * The password as bytes, and whether those bytes are a copy made here. A copy
 * is wiped after use; a caller's own `Uint8Array` is theirs to wipe.
 *
 * A password over `maxBytes` is refused before it reaches the module. A
 * string's UTF-16 length is a lower bound on its UTF-8 length, so a huge
 * string is refused without being encoded.
 */
function passwordBytes(
  password: string | Uint8Array,
  maxBytes: number,
): readonly [Uint8Array, boolean] {
  const tooLong = () =>
    new ScryptError("invalid-parameters", `the password is longer than ${maxBytes} bytes`);
  if (typeof password === "string") {
    if (password.length > maxBytes) throw tooLong();
    const bytes = stringBytes("password", password);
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
  throw new ScryptError("invalid-parameters", "the password must be a string or a Uint8Array");
}

/** The `maxPasswordBytes` option, checked, or its default. */
function maxPasswordBytes(value: number | undefined): number {
  return integer("maxPasswordBytes", value ?? DEFAULT_MAX_PASSWORD_BYTES, 1, MAX_PASSWORD_BYTES);
}

/** `options`, checked to be an object. */
function optionsObject<Options extends object>(options: Options): Options {
  if (typeof options !== "object" || options === null) {
    throw new ScryptError("invalid-parameters", "options must be an object");
  }
  return options;
}

/** `value`, checked to be an integer in `[min, max]`. */
function integer(name: string, value: number, min: number, max: number): number {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new ScryptError("invalid-parameters", `${name} must be an integer from ${min} to ${max}`);
  }
  return value;
}

/** The memory scrypt reserves for these costs, `128·r·(N + p)` bytes, in KiB. */
function memoryKiB(logN: number, r: number, p: number): number {
  return Math.ceil((128 * r * (2 ** logN + p)) / 1024);
}

/** The costs, checked against scrypt's ranges and wasm32's memory. */
function costs(logN: number, r: number, p: number): void {
  integer("ln", logN, MIN_LOG_N, MAX_LOG_N);
  integer("r", r, 1, MAX_RP);
  integer("p", p, 1, MAX_RP);
  if (r * p > MAX_RP) {
    throw new ScryptError("invalid-parameters", `r·p must be at most ${MAX_RP}`);
  }
  if (memoryKiB(logN, r, p) > MAX_MEMORY_KIB) {
    throw new ScryptError(
      "invalid-parameters",
      `these costs need more than the ${MAX_MEMORY_KIB} KiB a wasm32 module can address`,
    );
  }
}

/** The module's refusal to compute, as the error to throw. */
function refusedToCompute(outcome: { refusal: Refusal | undefined; thrown: number }): ScryptError {
  // The arguments were checked first, so the module refusing them means this
  // wrapper and the module disagree about what is valid.
  return new ScryptError(
    outcome.refusal === Refusal.Internal ? "internal" : "invalid-parameters",
    `the module refused (refusal ${outcome.thrown})`,
  );
}

/**
 * Derive `length` bytes from a password and salt with scrypt: the same bytes
 * `node:crypto.scryptSync(password, salt, length, { N, r, p })` gives.
 *
 * A string password or salt is encoded as UTF-8, as `node:crypto` encodes it.
 * The returned bytes are the caller's to wipe.
 *
 * @throws {ScryptError} `invalid-parameters` for an argument that is the wrong
 * type or out of range, checked before any work is done; `internal` when the
 * memory cost cannot be allocated.
 */
export function scrypt(
  password: string | Uint8Array,
  salt: string | Uint8Array,
  options: ScryptOptions,
): Uint8Array {
  optionsObject(options);
  const { N, r, p } = options;
  if (!Number.isInteger(N) || N < 2 || N > 2 ** MAX_LOG_N || (N & (N - 1)) !== 0) {
    throw new ScryptError("invalid-parameters", "N must be a power of two from 2 to 2^31");
  }
  const logN = Math.log2(N);
  costs(logN, r, p);
  const length = integer("length", options.length, MIN_KEY_BYTES, MAX_KEY_BYTES);
  const saltBytes =
    typeof salt === "string"
      ? stringBytes("salt", salt)
      : salt instanceof Uint8Array
        ? salt
        : undefined;
  if (saltBytes === undefined) {
    throw new ScryptError("invalid-parameters", "salt must be a string or a Uint8Array");
  }
  integer("salt length", saltBytes.length, 0, MAX_DERIVE_SALT_BYTES);
  const [bytes, owned] = passwordBytes(password, maxPasswordBytes(options.maxPasswordBytes));

  try {
    const outcome = call(() => wasmDerive(bytes, saltBytes, logN, r, p, length));
    if (!outcome.refused) return outcome.value;
    throw refusedToCompute(outcome);
  } finally {
    if (owned) bytes.fill(0);
  }
}

/** The salt to hash with: the caller's, or fresh bytes from Web Crypto. */
function resolveSalt(salt: Uint8Array | undefined, saltLength: number | undefined): Uint8Array {
  if (salt === undefined) {
    const length = integer("saltLength", saltLength ?? SALT_BYTES, MIN_SALT_BYTES, MAX_SALT_BYTES);
    return crypto.getRandomValues(new Uint8Array(length));
  }
  if (saltLength !== undefined) {
    throw new ScryptError("invalid-parameters", "give either salt or saltLength, not both");
  }
  if (!(salt instanceof Uint8Array)) {
    throw new ScryptError("invalid-parameters", "salt must be a Uint8Array");
  }
  integer("salt length", salt.length, MIN_SALT_BYTES, MAX_SALT_BYTES);
  return salt;
}

/**
 * Hash a password into a self-describing PHC string
 * (`$scrypt$ln=14,r=8,p=5$<salt>$<hash>`, the format passlib and the RustCrypto
 * crate share).
 *
 * Synchronous: the work happens on the calling thread. A `Uint8Array`
 * password is hashed as given and left for the caller to wipe.
 *
 * @throws {ScryptError} `invalid-parameters` for an argument that is the wrong
 * type or out of range, checked before any work is done; `internal` when the
 * memory cost cannot be allocated.
 */
export function hash(password: string | Uint8Array, options: HashOptions = {}): string {
  optionsObject(options);
  const logN = options.ln ?? LOG_N;
  const r = options.r ?? BLOCK_SIZE;
  const p = options.p ?? PARALLELISM;
  costs(logN, r, p);
  const length = integer("length", options.length ?? HASH_BYTES, MIN_HASH_BYTES, MAX_HASH_BYTES);
  const salt = resolveSalt(options.salt, options.saltLength);
  const [bytes, owned] = passwordBytes(password, maxPasswordBytes(options.maxPasswordBytes));

  try {
    const outcome = call(() => wasmHash(bytes, salt, logN, r, p, length));
    if (!outcome.refused) return outcome.value;
    throw refusedToCompute(outcome);
  } finally {
    if (owned) bytes.fill(0);
  }
}

/**
 * Verify a password against a stored `$scrypt$` PHC string.
 *
 * Returns `true` for a match and `false` for a wrong password, and throws for
 * everything else, so a caller can tell "wrong password" from "this stored
 * value cannot be checked".
 *
 * The costs come from the stored hash, which may be hostile or corrupt, so
 * they are capped: a hash asking for more than {@link VerifyOptions} allows is
 * refused before any memory is reserved.
 *
 * @throws {ScryptError} `malformed-hash` when the stored value is not a PHC
 * string with a salt and a digest; `unsupported-hash` when it is one but is
 * not a scrypt hash within the limits; `invalid-parameters` for an argument of
 * the wrong type or range; `internal` when the computation fails.
 */
export function verify(
  password: string | Uint8Array,
  stored: string,
  options: VerifyOptions = {},
): boolean {
  optionsObject(options);
  if (typeof stored !== "string") {
    throw new ScryptError("invalid-parameters", "the stored hash must be a string");
  }
  const maxMemory = integer(
    "maxMemoryKiB",
    options.maxMemoryKiB ?? DEFAULT_MAX_MEMORY_KIB,
    1,
    MAX_MEMORY_KIB,
  );
  const maxLn = integer("maxLn", options.maxLn ?? DEFAULT_MAX_LOG_N, MIN_LOG_N, MAX_LOG_N);
  const maxR = integer("maxR", options.maxR ?? DEFAULT_MAX_BLOCK_SIZE, 1, MAX_RP);
  const maxP = integer("maxP", options.maxP ?? DEFAULT_MAX_PARALLELISM, 1, MAX_RP);
  const [bytes, owned] = passwordBytes(password, maxPasswordBytes(options.maxPasswordBytes));

  let outcome: Outcome<boolean>;
  try {
    outcome = call(() => wasmVerify(bytes, stored, maxMemory, maxLn, maxR, maxP));
  } finally {
    if (owned) bytes.fill(0);
  }

  if (!outcome.refused) return outcome.value;
  switch (outcome.refusal) {
    case Refusal.Invalid:
      throw new ScryptError("malformed-hash", "the stored value is not a PHC string");
    case Refusal.Unsupported:
      throw new ScryptError(
        "unsupported-hash",
        "the stored value is not a scrypt hash within the allowed limits",
      );
    default:
      throw new ScryptError("internal", `the module refused to verify (refusal ${outcome.thrown})`);
  }
}
