//! Verify browser profile claims against independently captured wire material.
//! No network access, runtime backend, libpcap or unsafe code is used here.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
/// Base-profile API bridge; the only module coupled to profile types.
pub mod adapter;
/// Capture container parsing and bounded directional flow reassembly.
#[cfg(feature = "capture")]
pub mod capture;
/// Offline verifier CLI, shared by binary and example.
#[cfg(feature = "capture")]
pub mod cli;
/// HTTP/2 first-frame and HPACK parsing.
pub mod h2;
/// Stateful HPACK inventory of all captured requests.
pub mod h2_requests;
/// HTTP/3 control and request stream parsing.
pub mod h3;
#[cfg(feature = "capture")]
mod ip;
mod model;
mod observation;
/// Bounded QPACK field-section decoding.
pub mod qpack;
mod qpack_static;
/// QUIC Initial decryption and CRYPTO reassembly.
pub mod quic;
/// Key-log authenticated QUIC application streams.
#[cfg(feature = "capture")]
pub mod quic_app;
mod quic_initial;
mod report;
/// QUIC Retry integrity and connection-ID binding.
pub mod retry;
/// Test key-log import and TLS 1.3 traffic authentication.
#[cfg(feature = "capture")]
pub mod secrets;
mod summary;
pub use model::*;
pub use report::*;
pub use summary::*;

/// Common fallible result, with errors containing no packet contents or endpoints.
pub type Result<T> = std::result::Result<T, String>;
/// Maximum accepted reference/capture byte size (16 MiB).
pub const MAX_INPUT: usize = 16 * 1024 * 1024;
