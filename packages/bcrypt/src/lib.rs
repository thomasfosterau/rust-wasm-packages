//! bcrypt password verification for the Cloudflare Workers runtime.
//!
//! The `bcrypt` crate's raw bcrypt function, compiled to
//! `wasm32-unknown-unknown`, behind one entry point that parses a stored
//! `$2a$` / `$2b$` / `$2y$` hash, refuses costs above the caller's limit, and
//! compares in constant time. There is no hashing entry point: the package
//! exists to accept hashes imported from older systems, not to write new ones.
//!
//! ## Boundary
//!
//! `verify` is a `#[wasm_bindgen]` export, called through the glue
//! `wasm-bindgen --target web` generates. Its inputs arrive as copies in
//! linear memory, released through [`WipingAllocator`], so they are zeroed.
//! Refusals are a [`Refusal`] code rather than a panic, which would trap.

use std::alloc::{GlobalAlloc, Layout, System};
use subtle::ConstantTimeEq;
use wasm_bindgen::prelude::wasm_bindgen;

/// The system allocator, but every allocation is overwritten with zeros when
/// it is released.
///
/// The glue's copies of the password and the stored hash are released through
/// it. The module's memory lives as long as the isolate, so anything freed
/// unwiped would stay readable until a later allocation happened to reuse it.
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
/// well past the deepest frame bcrypt uses (its Blowfish state is about 4 KiB), and a small
/// fraction of the 1 MiB stack.
const STACK_BLEACH_BYTES: usize = 64 * 1024;

/// Overwrite the stack below the caller with zeros.
///
/// On `wasm32-unknown-unknown` the stack frames of the functions an entry point
/// called (the Blowfish state keyed with the password, the padded password) live
/// in linear memory and are not cleared when they return. Called by each entry
/// point after its work (see [`bleached`]), this frame lies over theirs.
#[inline(never)]
#[expect(
    clippy::large_stack_arrays,
    reason = "the point is to cover the stack bcrypt's frames used"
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
        /// The stored value is not a bcrypt hash: the wrong length, a cost
        /// that is not two digits from 04 to 31, or a character outside
        /// bcrypt's base64 alphabet.
        Invalid = 1,
        /// The stored value is not a `$2a$`, `$2b$` or `$2y$` hash, or its cost
        /// is above the caller's limit.
        Unsupported = 2,
    }
}

/// bcrypt's base64 alphabet (OpenBSD's), which differs from RFC 4648's in
/// order: `./` first, then letters and digits.
const ALPHABET: &[u8; 64] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The length of a stored hash: `$2b$NN$`, 22 characters of salt and 31 of
/// digest.
const HASH_LEN: usize = 60;

/// The most password bytes bcrypt reads, its terminating NUL included.
const KEY_BYTES: usize = 72;

/// Decode bcrypt base64 into `out`, which takes `⌊6·len/8⌋` bytes. The spare
/// low bits of the last character are ignored, as OpenBSD's decoder does.
fn decode(text: &[u8], out: &mut [u8]) -> Option<()> {
    let mut bits: u32 = 0;
    let mut held = 0;
    let mut written = 0;
    for &byte in text {
        let value = ALPHABET.iter().position(|&c| c == byte)?;
        bits = (bits << 6) | u32::try_from(value).ok()?;
        held += 6;
        if held >= 8 {
            held -= 8;
            if written < out.len() {
                out[written] = (bits >> held).to_le_bytes()[0];
                written += 1;
            }
        }
    }
    (written == out.len()).then_some(())
}

/// A stored hash's cost, salt and digest.
struct Stored {
    cost: u32,
    salt: [u8; 16],
    digest: [u8; 23],
}

/// Parse `$2a$`, `$2b$` or `$2y$` hashes.
///
/// # Errors
/// [`Refusal::Unsupported`] for another prefix (a `$2x$` or `$2$` hash, or
/// another algorithm), [`Refusal::Invalid`] for anything else that is not a
/// bcrypt hash.
fn parse(stored: &str) -> Result<Stored, Refusal> {
    let bytes = stored.as_bytes();
    let prefix = bytes.get(..4).ok_or(Refusal::Invalid)?;
    if !matches!(prefix, b"$2a$" | b"$2b$" | b"$2y$") {
        return Err(if bytes.first() == Some(&b'$') {
            Refusal::Unsupported
        } else {
            Refusal::Invalid
        });
    }
    if bytes.len() != HASH_LEN || bytes[6] != b'$' {
        return Err(Refusal::Invalid);
    }
    let (tens, units) = (bytes[4], bytes[5]);
    if !tens.is_ascii_digit() || !units.is_ascii_digit() {
        return Err(Refusal::Invalid);
    }
    let cost = u32::from(tens - b'0') * 10 + u32::from(units - b'0');
    if !(4..=31).contains(&cost) {
        return Err(Refusal::Invalid);
    }
    let mut salt = [0; 16];
    let mut digest = [0; 23];
    decode(&bytes[7..29], &mut salt).ok_or(Refusal::Invalid)?;
    decode(&bytes[29..], &mut digest).ok_or(Refusal::Invalid)?;
    Ok(Stored { cost, salt, digest })
}

/// Run bcrypt over `password` as OpenBSD's `$2b$` reads it: the password, then
/// a NUL, cut to 72 bytes. Bytes past the 72nd never count. Returns whether the
/// result matches `stored`, compared in constant time.
///
/// Never inlined, so its frame, which holds the padded password and bcrypt's
/// output, lies under the stack [`bleach_stack`] wipes afterwards.
#[inline(never)]
fn matches(password: &[u8], stored: &Stored) -> bool {
    let mut key = [0; KEY_BYTES];
    let copied = password.len().min(KEY_BYTES);
    key[..copied].copy_from_slice(&password[..copied]);
    let length = (copied + 1).min(KEY_BYTES);
    let computed = bcrypt::bcrypt(stored.cost, stored.salt, &key[..length]);
    bool::from(computed[..23].ct_eq(&stored.digest))
}

/// Verify `password` against a stored `$2a$`, `$2b$` or `$2y$` bcrypt hash,
/// refusing a cost above `max_cost` before doing any work. The comparison is
/// constant-time. Only the first 72 bytes of the password count, as in every
/// bcrypt.
///
/// # Errors
/// [`Refusal::Invalid`] when `stored` is not a bcrypt hash;
/// [`Refusal::Unsupported`] when it is another kind of hash, or its cost is
/// above `max_cost`.
#[wasm_bindgen]
pub fn verify(password: &[u8], stored: &str, max_cost: u8) -> Result<bool, Refusal> {
    bleached(|| {
        let stored = parse(stored)?;
        if stored.cost > u32::from(max_cost) {
            return Err(Refusal::Unsupported);
        }
        Ok(matches(password, &stored))
    })
}
