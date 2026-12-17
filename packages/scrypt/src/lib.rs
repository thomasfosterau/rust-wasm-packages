//! scrypt key derivation and password hashing for the Cloudflare Workers
//! runtime.
//!
//! A thin wrapper over the `RustCrypto` `scrypt` crate, compiled to
//! `wasm32-unknown-unknown`: no WASI, no threads and no syscalls, so it runs
//! where Web Crypto has no scrypt and `node:crypto` is unavailable.
//!
//! ## Boundary
//!
//! The entry points are `#[wasm_bindgen]` exports, called through the glue
//! `wasm-bindgen --target web` generates. Inputs arrive as byte slices the glue
//! copies into linear memory, and results leave as values the glue copies out;
//! every copy, and scrypt's own working memory, is released through
//! [`WipingAllocator`], so it is zeroed. Refusals are a [`Refusal`] code rather
//! than a panic, which would trap. A failed allocation aborts, which traps.
//!
//! **The salt is supplied by the caller**, not generated here, which keeps
//! `getrandom` out of the build.

use scrypt::password_hash::phc::{self, PasswordHash};
use scrypt::password_hash::{self, PasswordHasher};
use scrypt::{Params, Scrypt};
use std::alloc::{GlobalAlloc, Layout, System};
use wasm_bindgen::prelude::wasm_bindgen;

/// The system allocator, but every allocation is overwritten with zeros when
/// it is released.
///
/// scrypt frees its `V` and `B` buffers without wiping them, and they are
/// derived from the password. The module's memory lives as long as the
/// isolate, so anything freed unwiped would stay readable until a later
/// allocation happened to reuse it.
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
/// well past the deepest frame scrypt, PBKDF2 and SHA-256 use, and a small
/// fraction of the 1 MiB stack.
const STACK_BLEACH_BYTES: usize = 64 * 1024;

/// Overwrite the stack below the caller with zeros.
///
/// On `wasm32-unknown-unknown` the stack frames of the functions an entry point
/// called (the HMAC state keyed with the password, the PHC output buffer) live
/// in linear memory and are not cleared when they return. Called by each entry
/// point after its work (see [`bleached`]), this frame lies over theirs.
#[inline(never)]
#[expect(
    clippy::large_stack_arrays,
    reason = "the point is to cover the stack scrypt's frames used"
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
        /// `derive` and `hash`: the parameters are not valid for scrypt.
        /// `verify`: the stored value is not a PHC string with a salt and digest.
        Invalid = 1,
        /// `hash`: the salt cannot be encoded into a PHC string.
        /// `verify`: the stored value is a PHC string, but not a scrypt hash
        /// this module will verify.
        Unsupported = 2,
        /// The computation itself failed.
        Internal = 3,
    }
}

/// scrypt's parameters, refusing `N = 1` (`log_n = 0`), which RFC 7914 rules
/// out and `node:crypto` rejects, though the crate accepts it.
fn params(log_n: u8, r: u32, p: u32) -> Option<Params> {
    if log_n == 0 {
        return None;
    }
    Params::new(log_n, r, p).ok()
}

/// The memory scrypt reserves for `params`, in KiB, rounded up: `V` is
/// `128·r·N` bytes and `B` is `128·r·p`.
fn memory_kib(params: &Params) -> u128 {
    let bytes = 128 * u128::from(params.r()) * (u128::from(params.n()) + u128::from(params.p()));
    bytes.div_ceil(1024)
}

/// Derive `output_len` raw bytes from `password` and `salt` with scrypt
/// (RFC 7914), `N = 2^log_n`: the same bytes `node:crypto.scryptSync` gives.
///
/// # Errors
/// [`Refusal::Invalid`] when the parameters are not valid for scrypt or the
/// output length is zero.
#[wasm_bindgen]
pub fn derive(
    password: &[u8],
    salt: &[u8],
    log_n: u8,
    r: u32,
    p: u32,
    output_len: usize,
) -> Result<Vec<u8>, Refusal> {
    bleached(|| {
        let params = params(log_n, r, p).ok_or(Refusal::Invalid)?;
        let mut output = vec![0; output_len];
        scrypt::scrypt(password, salt, &params, &mut output).map_err(|_| Refusal::Invalid)?;
        Ok(output)
    })
}

/// Hash `password` with `salt` into a PHC string
/// (`$scrypt$ln=…,r=…,p=…$<salt>$<hash>`), with a digest of `output_len`
/// bytes.
///
/// # Errors
/// [`Refusal::Invalid`] when the parameters or digest length are not valid,
/// [`Refusal::Unsupported`] when the salt cannot be encoded into a PHC string
/// (fewer than 8 or more than 48 bytes).
#[wasm_bindgen]
pub fn hash(
    password: &[u8],
    salt: &[u8],
    log_n: u8,
    r: u32,
    p: u32,
    output_len: usize,
) -> Result<String, Refusal> {
    bleached(|| {
        let params = params(log_n, r, p).ok_or(Refusal::Invalid)?;
        let params =
            Params::new_with_output_len(params.log_n(), params.r(), params.p(), output_len)
                .map_err(|_| Refusal::Invalid)?;
        // Checked here so an out-of-range salt is refused before any work.
        let salt = phc::Salt::new(salt).map_err(|_| Refusal::Unsupported)?;
        Scrypt::from(params)
            .hash_password_with_salt(password, &salt)
            .map(|phc| phc.to_string())
            .map_err(|_| Refusal::Internal)
    })
}

/// Verify `password` against a stored `$scrypt$` PHC string, refusing hashes
/// whose parameters exceed the caller's limits.
///
/// The limits are checked before any memory is reserved, so a hostile stored
/// value cannot make verification expensive. The comparison is constant-time.
///
/// # Errors
/// [`Refusal::Invalid`] when `stored` is not a PHC string carrying both a salt
/// and a digest; [`Refusal::Unsupported`] when it is one but is not a scrypt
/// hash this module will verify (another algorithm, a version field, invalid
/// parameters, or a cost above `max_memory_kib` / `max_log_n` / `max_r` /
/// `max_p`).
#[wasm_bindgen]
pub fn verify(
    password: &[u8],
    stored: &str,
    max_memory_kib: u32,
    max_log_n: u8,
    max_r: u32,
    max_p: u32,
) -> Result<bool, Refusal> {
    bleached(|| {
        let parsed = match PasswordHash::new(stored) {
            Ok(parsed) => parsed,
            // A well-formed PHC string whose salt is shorter than the PHC
            // format allows is an unsupported hash, not a malformed string.
            Err(phc::Error::SaltTooShort) => return Err(Refusal::Unsupported),
            Err(_) => return Err(Refusal::Invalid),
        };
        let (Some(salt), Some(expected)) = (parsed.salt, parsed.hash) else {
            return Err(Refusal::Invalid);
        };
        if parsed.algorithm != scrypt::phc::ALG_ID {
            return Err(Refusal::Unsupported);
        }

        let params = Params::try_from(&parsed).map_err(|_| Refusal::Unsupported)?;
        if params.log_n() == 0
            || params.log_n() > max_log_n
            || params.r() > max_r
            || params.p() > max_p
            || memory_kib(&params) > u128::from(max_memory_kib)
        {
            return Err(Refusal::Unsupported);
        }

        // `Output`'s equality is constant-time.
        match Scrypt::from(params).hash_password_with_salt(password, &salt) {
            Ok(computed) => Ok(computed.hash == Some(expected)),
            Err(password_hash::Error::Crypto) => Err(Refusal::Internal),
            Err(_) => Err(Refusal::Unsupported),
        }
    })
}
