//! Schema 2 shared by all browser families. Lists preserve wire order
//! unless a field explicitly allows reordering.

use serde::Deserialize;

pub mod http2;
pub mod identity;
pub mod quic;
pub mod tls;

pub use http2::*;
pub use identity::*;
pub use quic::*;
pub use tls::*;

use crate::schema2::family::Family;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserProfile {
    pub family: Family,
    /// Only schema 2 is accepted here.
    pub schema: u32,
    /// Full browser version.
    pub version: String,
    /// Chromium version of Edge or Opera. An unknown value requires
    /// `chromium_full_version` in `not_captured`.
    pub engine_version: Option<String>,
    pub engine_version_source: Option<EngineVersionSource>,
    pub measured_on: String,
    /// Explicit list of gaps in the measurement.
    pub not_captured: Vec<String>,
    /// Untrusted qualification claim from the input.
    pub qualified: bool,
    pub identity: IdentityProfile,
    /// TCP.
    pub tls: TlsProfile,
    pub quic: QuicProfile,
    pub http2: Http2Profile,
}

/// Source of the engine version for Edge or Opera.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum EngineVersionSource {
    #[serde(rename = "wire")]
    Wire,
    /// Written `bundle-not-wire` by the Opera entry; `bundle_not_wire` is
    /// accepted too.
    #[serde(rename = "bundle-not-wire", alias = "bundle_not_wire")]
    BundleNotWire,
}

impl BrowserProfile {
    pub fn is_not_captured(&self, field: &str) -> bool {
        self.not_captured.iter().any(|name| name == field)
    }
}
