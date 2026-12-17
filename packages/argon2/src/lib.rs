//! argon2id password hashing for the Cloudflare Workers runtime.
//!
//! A thin wrapper over the `RustCrypto` `argon2` crate, compiled to
//! `wasm32-unknown-unknown`. Two properties of that target are the whole point
//! of building this in-repo rather than consuming `@node-rs/argon2`:
//!
//! * **No WASI.** `@node-rs/argon2`'s only Workers-viable artifact is a
//!   `wasm32-wasi` build whose loader reaches for `node:fs` / `node:wasi` /
//!   `node:worker_threads`, none of which exist under `nodejs_compat`.
//!   `wasm32-unknown-unknown` has no syscall surface to shim.
//! * **No async task pool.** napi-rs spawns a `Worker` for its async exports on
//!   first use, which workerd cannot do. There is nothing here but exported
//!   functions running on the calling thread.
//!
//! ## Boundary
//!
//! The entry points are `#[wasm_bindgen]` exports, called through the glue
//! `wasm-bindgen --target web` generates. Inputs arrive as byte slices the glue
//! copies into linear memory, and results leave as values the glue copies out;
//! every copy is released through [`WipingAllocator`], so it is zeroed. Every
//! entry point is pure computation over caller-supplied bytes, and refusals are
//! a [`Refusal`] code rather than a panic, which would trap.
//!
//! **The salt is supplied by the caller**, not generated here. That keeps
//! `getrandom` (and therefore any syscall dependency) out of the build
//! entirely; the JS side uses Web Crypto, which is a better entropy source on
//! this runtime anyway.

use argon2::PasswordHash;
use argon2::password_hash::phc::{self, Salt};
use argon2::password_hash::{self, PasswordHasher};
use argon2::{Algorithm, Argon2, AssociatedData, Params, ParamsBuilder, Version};
use std::alloc::{GlobalAlloc, Layout, System};
use wasm_bindgen::prelude::wasm_bindgen;

/// The system allocator, but every allocation is overwritten with zeros when
/// it is released.
///
/// argon2 frees its working memory without wiping it (its `zeroize` feature
/// covers H0 and the final block, not the memory blocks), and the first blocks
/// of each lane are enough to recompute the digest without the password. The
/// module's memory lives as long as the isolate, so anything freed unwiped
/// stays readable until a later allocation happens to reuse it.
struct WipingAllocator;

// SAFETY: every method forwards to `System` with the same arguments; `dealloc`
// only writes inside the block it is about to release.
unsafe impl GlobalAlloc for WipingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged; the caller upholds `GlobalAlloc::alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged; the caller upholds `GlobalAlloc::alloc_zeroed`'s contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` is a live block of `layout.size()` bytes from this
        // allocator (`GlobalAlloc::dealloc`'s contract), not yet released.
        unsafe { core::ptr::write_bytes(ptr, 0, layout.size()) };
        // Makes the zeros observable, so the writes before a free are kept.
        core::hint::black_box(ptr);
        // SAFETY: forwarded unchanged; the caller upholds `GlobalAlloc::dealloc`'s contract.
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: WipingAllocator = WipingAllocator;

/// How much of the shadow stack below an entry point [`bleach_stack`] wipes:
/// well past the deepest frame argon2 and Blake2b use, and a small fraction of
/// the 1 MiB stack.
const STACK_BLEACH_BYTES: usize = 64 * 1024;

/// Overwrite the stack below the caller with zeros.
///
/// On `wasm32-unknown-unknown` the stack frames of the functions an entry point
/// called (argon2's H0, the Blake2b state that absorbed the password) live in
/// linear memory and are not cleared when they return. Called by each entry
/// point after its work (see [`bleached`]), this frame lies over theirs.
#[inline(never)]
#[expect(
    clippy::large_stack_arrays,
    reason = "the point is to cover the stack argon2's frames used"
)]
fn bleach_stack() {
    let mut scratch = [0u8; STACK_BLEACH_BYTES];
    // SAFETY: writes exactly the bytes of `scratch`.
    unsafe { core::ptr::write_bytes(scratch.as_mut_ptr(), 0, STACK_BLEACH_BYTES) };
    core::hint::black_box(&mut scratch);
}

/// Run an entry point's work, then [`bleach_stack`].
fn bleached<T>(work: impl FnOnce() -> T) -> T {
    let result = work();
    bleach_stack();
    result
}

pub use refusal::Refusal;

mod refusal {
    // wasm-bindgen's generated conversion from a JavaScript number compares
    // `f64`s, outside the enum's own item, so the allow covers this module.
    #![allow(clippy::float_cmp)]

    use wasm_bindgen::prelude::wasm_bindgen;

    /// Why an entry point refused, as a number the glue passes to JavaScript.
    #[wasm_bindgen]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Refusal {
        /// `hash`: the parameters are not valid for argon2.
        /// `verify`: the stored value is not a PHC string with a salt and digest.
        Invalid = 1,
        /// `hash`: the salt cannot be encoded into a PHC string.
        /// `verify`: the stored value is a PHC string, but not an argon2 hash this
        /// module will verify.
        Unsupported = 2,
        /// The computation itself failed.
        Internal = 3,
    }
}

/// Trap when argon2 could not reserve its working memory.
///
/// argon2 0.6 reports a failed allocation as an error instead of aborting.
/// Every entry point turns it back into a trap, so a memory cost the runtime
/// cannot provide fails the same way whichever entry point hit it: the JS side
/// sees a trap, retires the instance and throws `internal`.
fn trap_if_out_of_memory(error: password_hash::Error) -> password_hash::Error {
    if error == password_hash::Error::OutOfMemory {
        // `wasm32-unknown-unknown` lowers an abort to the `unreachable` trap.
        std::process::abort();
    }
    error
}

/// `0` = argon2d, `1` = argon2i, `2` = argon2id — the numbering of the argon2
/// specification's `y` parameter.
fn algorithm(id: u32) -> Option<Algorithm> {
    match id {
        0 => Some(Algorithm::Argon2d),
        1 => Some(Algorithm::Argon2i),
        2 => Some(Algorithm::Argon2id),
        _ => None,
    }
}

/// The argon2 context for one call: the variant, the costs, the associated
/// data `X` and the secret `K` (RFC 9106 §3.1). An empty secret or associated
/// data is the same as none.
///
/// # Errors
/// [`Refusal::Invalid`] when any of them is not a valid argon2 input.
fn context<'key>(
    secret: &'key [u8],
    data: &[u8],
    variant: u32,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    output_len: usize,
) -> Result<Argon2<'key>, Refusal> {
    let algorithm = algorithm(variant).ok_or(Refusal::Invalid)?;
    let params = ParamsBuilder::new()
        .m_cost(m_cost)
        .t_cost(t_cost)
        .p_cost(p_cost)
        .output_len(output_len)
        .data(AssociatedData::new(data).map_err(|_| Refusal::Invalid)?)
        .build()
        .map_err(|_| Refusal::Invalid)?;
    keyed(secret, algorithm, Version::V0x13, params)
}

/// `Argon2::new_with_secret`, or `Argon2::new` for an empty secret.
fn keyed(
    secret: &[u8],
    algorithm: Algorithm,
    version: Version,
    params: Params,
) -> Result<Argon2<'_>, Refusal> {
    if secret.is_empty() {
        return Ok(Argon2::new(algorithm, version, params));
    }
    Argon2::new_with_secret(secret, algorithm, version, params).map_err(|_| Refusal::Invalid)
}

/// Hash `password` with `salt` into a PHC string
/// (`$argon2id$v=19$m=…,t=…,p=…[,data=…]$<salt>$<hash>`), choosing the
/// variant, the cost parameters, the digest length, and optionally a secret
/// `K` (never encoded) and associated data `X` (encoded as `data=`).
///
/// # Errors
/// [`Refusal::Invalid`] when the variant, costs, digest length, secret or
/// associated data are not valid argon2 inputs, [`Refusal::Unsupported`] when
/// the salt cannot be encoded, and [`Refusal::Internal`] when hashing itself
/// fails.
#[wasm_bindgen]
#[expect(
    clippy::too_many_arguments,
    reason = "flat arguments cross the wasm-bindgen boundary without a JS object"
)]
pub fn hash(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    data: &[u8],
    variant: u32,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    output_len: usize,
) -> Result<String, Refusal> {
    bleached(|| {
        let argon2 = context(secret, data, variant, m_cost, t_cost, p_cost, output_len)?;
        // `Salt` enforces the PHC length bounds, so an out-of-range salt is
        // rejected here rather than producing an unparseable hash.
        let salt = Salt::new(salt).map_err(|_| Refusal::Unsupported)?;
        argon2
            .hash_password_with_salt(password, &salt)
            .map_err(trap_if_out_of_memory)
            .map(|phc| phc.to_string())
            .map_err(|_| Refusal::Internal)
    })
}

/// Derive `output_len` raw bytes from `password` and `salt`: the argon2 tag
/// itself, for key derivation, with the same inputs as [`hash`].
///
/// # Errors
/// [`Refusal::Invalid`] when any input is not valid for argon2 (a salt under
/// 8 bytes, say).
#[wasm_bindgen]
#[expect(
    clippy::too_many_arguments,
    reason = "flat arguments cross the wasm-bindgen boundary without a JS object"
)]
pub fn derive(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    data: &[u8],
    variant: u32,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    output_len: usize,
) -> Result<Vec<u8>, Refusal> {
    bleached(|| {
        let argon2 = context(secret, data, variant, m_cost, t_cost, p_cost, output_len)?;
        let mut output = vec![0; output_len];
        match argon2.hash_password_into(password, salt, &mut output) {
            Ok(()) => Ok(output),
            // The same trap as `trap_if_out_of_memory`, from the raw API's
            // own error type.
            Err(argon2::Error::OutOfMemory) => std::process::abort(),
            Err(_) => Err(Refusal::Invalid),
        }
    })
}

/// Verify `password` against a stored PHC string, keyed with `secret` (empty
/// for none), refusing hashes whose cost parameters exceed the caller's
/// limits. Associated data comes from the stored value's `data=`.
///
/// The limits are checked before any memory is reserved, so a hostile stored
/// value cannot make verification expensive. The comparison is constant-time.
///
/// # Errors
/// [`Refusal::Invalid`] when `stored` is not a PHC string carrying both a salt
/// and a digest; [`Refusal::Unsupported`] when it is one but is not an argon2
/// hash this module will verify (an unknown algorithm or version, invalid
/// parameters, or a cost above `max_m_cost` / `max_t_cost` / `max_p_cost`);
/// [`Refusal::Internal`] when the computation itself fails.
#[wasm_bindgen]
#[expect(clippy::similar_names, reason = "argon2's own m, t and p costs")]
pub fn verify(
    password: &[u8],
    stored: &str,
    secret: &[u8],
    max_m_cost: u32,
    max_t_cost: u32,
    max_p_cost: u32,
) -> Result<bool, Refusal> {
    bleached(|| {
        let parsed = match PasswordHash::new(stored) {
            Ok(parsed) => parsed,
            // A well-formed PHC string whose salt is shorter than argon2 allows
            // is an unsupported argon2 hash, not a malformed string.
            Err(phc::Error::SaltTooShort) => return Err(Refusal::Unsupported),
            Err(_) => return Err(Refusal::Invalid),
        };
        let (Some(salt), Some(expected)) = (parsed.salt, parsed.hash) else {
            return Err(Refusal::Invalid);
        };

        let algorithm =
            Algorithm::try_from(parsed.algorithm.as_str()).map_err(|_| Refusal::Unsupported)?;
        let version = match parsed.version {
            Some(version) => Version::try_from(version).map_err(|_| Refusal::Unsupported)?,
            // The argon2 encoding leaves the version out only for 0x10, the
            // version that predates the field.
            None => Version::V0x10,
        };
        let params = Params::try_from(&parsed).map_err(|_| Refusal::Unsupported)?;
        if params.m_cost() > max_m_cost
            || params.t_cost() > max_t_cost
            || params.p_cost() > max_p_cost
        {
            return Err(Refusal::Unsupported);
        }

        // Hashed and compared here rather than through `verify_password`, which
        // ignores this `Argon2`'s version and reads a versionless hash as 0x13.
        // `Output`'s equality is constant-time.
        match keyed(secret, algorithm, version, params)?
            .hash_password_with_salt(password, &salt)
            .map_err(trap_if_out_of_memory)
        {
            Ok(computed) => Ok(computed.hash == Some(expected)),
            Err(password_hash::Error::Crypto) => Err(Refusal::Internal),
            // What is left is the algorithm rejecting its input (a salt shorter
            // than argon2 allows, say): the stored value's fault, not ours.
            Err(_) => Err(Refusal::Unsupported),
        }
    })
}
