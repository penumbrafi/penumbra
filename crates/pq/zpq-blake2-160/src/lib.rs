//! Bonsai (ZPQ-B2SB-160) is a hash-based post-quantum signature scheme proposed for
//! Zcash transparent outputs. See `docs/spec.md` for the full definition.
//!
//! [`verify`] and [`is_canonical`] need no allocation and no standard library. The `sign`
//! feature adds the reference signer, `SigningKey`. The default `std` feature enables `sign`.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "sign")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

#[cfg(feature = "sign")]
mod backend;
mod canonical;
mod fors;
mod hash;
pub mod params;
#[cfg(feature = "sign")]
mod sign;
#[cfg(all(test, feature = "sign"))]
mod tests;
#[cfg(feature = "trace")]
pub mod trace;
#[cfg(not(feature = "trace"))]
mod trace;
mod verify;
mod wots;

pub use canonical::is_canonical;
pub use params::{MAX_CONTEXT_BYTES, PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
#[cfg(feature = "sign")]
pub use sign::{Error, KeyMode, SigningKey};
pub use verify::verify;
