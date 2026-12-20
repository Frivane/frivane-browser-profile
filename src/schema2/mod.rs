//! Offline schema 2 TOML inspection. These documents describe proposed
//! transport settings. They cannot create entries in the embedded registry.
//! The measured JSON model and this TOML schema have separate parsers.

mod chromium;
mod codepoints;
mod family;
mod gecko;
mod limits;
mod parse;
mod schema;
mod webkit;

#[cfg(test)]
mod parse_tests;

use crate::{Browser, ProfileError};
use family::Family;
use schema::BrowserProfile;

pub use family::Engine;
pub use parse::MAX_PROFILE_TEXT;

/// An immutable, structurally checked document. No release status is conferred.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedProfile(BrowserProfile);

/// Parse a bounded schema 2 TOML document and check cross-field consistency.
/// Call [ParsedProfile::validate_family] separately for engine-specific rules.
pub fn parse_profile(text: &str) -> Result<ParsedProfile, ProfileError> {
    parse::parse_profile(text)
        .map(ParsedProfile)
        .map_err(|e| ProfileError::Invalid(e.0))
}

impl ParsedProfile {
    /// Browser named by the input.
    pub fn browser(&self) -> Browser {
        match self.0.family {
            Family::Chrome => Browser::Chrome,
            Family::Edge => Browser::Edge,
            Family::Opera => Browser::Opera,
            Family::Firefox => Browser::Firefox,
            Family::Safari => Browser::Safari,
        }
    }

    /// Rendering engine selected by the family.
    pub fn engine(&self) -> Engine {
        self.0.family.engine()
    }

    /// Canonical version preserving the number of components.
    pub fn version(&self) -> &str {
        &self.0.version
    }

    /// Browser engine version if the document supplies one independently.
    pub fn engine_version(&self) -> Option<&str> {
        self.0.engine_version.as_deref()
    }

    /// Fields the document explicitly declares unmeasured.
    pub fn not_captured(&self) -> &[String] {
        &self.0.not_captured
    }

    /// Untrusted input flag. Setting it cannot authorize a release.
    pub fn claims_qualification(&self) -> bool {
        self.0.qualified
    }

    /// Return baseline stack limitations for both hellos, QUIC and HTTP/2.
    /// An empty result gives no guarantee of browser equivalence.
    pub fn stock_violations(&self) -> Vec<&'static str> {
        limits::stock_violations(&self.0)
    }

    /// Check the family shape without invoking a backend or assuming any
    /// particular browser build was measured. For a known capture, also
    /// compare the entire parsed document with [Self::matches_reference].
    pub fn validate_family(&self) -> Result<(), ProfileError> {
        match self.engine() {
            Engine::Chromium => chromium::validate(&self.0),
            Engine::Gecko => gecko::validate(&self.0),
            Engine::WebKit => webkit::validate(&self.0),
        }
        .map_err(|e| ProfileError::Invalid(e.0))
    }

    /// Compare all fields against a caller-supplied reference. Only the order
    /// of gap names is insignificant. The caller must establish provenance.
    pub fn matches_reference(&self, reference: &Self) -> bool {
        let mut actual = self.0.clone();
        let mut expected = reference.0.clone();
        actual.not_captured.sort();
        expected.not_captured.sort();
        actual == expected
    }
}
