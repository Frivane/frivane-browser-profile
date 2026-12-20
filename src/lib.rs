//! Immutable measured browser profiles with explicit provenance and capture gaps.
//!
//! ```
//! use frivane_browser_profile::{Registry, Browser, Os, Channel};
//! let p = Registry::embedded().latest(Browser::Chrome, Os::Macos, Channel::Stable)?;
//! assert_eq!(p.data().schema, 2);
//! # Ok::<(), frivane_browser_profile::ProfileError>(())
//! ```
#![deny(missing_docs)]
#![forbid(unsafe_code)]
mod model;
mod recipe;
pub mod schema2;
pub use model::*;
use recipe::validate_transport_recipe;
pub use recipe::QuicTransport;
/// TLS fingerprint parsing used by optional verification.
#[cfg(feature = "verify")]
pub mod fingerprint;
/// Explicit data conversion to the companion QUIC recipe schema.
pub mod quic_adapter;
/// Field-level offline verification and bounded wire parsers.
#[cfg(feature = "verify")]
pub mod verify;
