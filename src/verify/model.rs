use crate::verify::{Result, MAX_INPUT};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Stable field names mapped to scalars or ordered arrays.
pub type Fields = BTreeMap<String, Value>;

/// Measurement identity and acquisition chain, supplied by the operator.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// Browser family, such as chrome, firefox, safari, edge or opera.
    pub browser: String,
    /// Exact browser build version.
    pub version: String,
    /// Client operating system.
    pub os: String,
    /// Capture date, YYYY-MM-DD.
    pub captured_on: String,
    /// Acquisition method (listener, pcap, netlog, etc.).
    pub method: String,
    /// Sanitized acquisition receipt or source description; never an endpoint.
    pub source: String,
    /// Explicit list of redactions; raw wire data may still contain sensitive data.
    pub redactions: Vec<String>,
}
impl Provenance {
    /// Reject blank identity, date or acquisition metadata.
    pub fn validate(&self) -> Result<()> {
        if [
            &self.browser,
            &self.version,
            &self.os,
            &self.method,
            &self.source,
        ]
        .iter()
        .any(|v| v.trim().is_empty() || v.len() > 4096)
        {
            return Err("incomplete provenance".into());
        }
        let d = self.captured_on.as_bytes();
        if d.len() != 10
            || d[4] != b'-'
            || d[7] != b'-'
            || !d
                .iter()
                .enumerate()
                .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
        {
            return Err("capture date must be YYYY-MM-DD".into());
        }
        let year: u32 = self.captured_on[..4].parse().map_err(|_| "invalid year")?;
        let month: usize = self.captured_on[5..7]
            .parse()
            .map_err(|_| "invalid month")?;
        let day: u32 = self.captured_on[8..].parse().map_err(|_| "invalid day")?;
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days = [
            31,
            if leap { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ];
        if year == 0 || !(1..=12).contains(&month) || day == 0 || day > days[month - 1] {
            return Err("invalid calendar capture date".into());
        }
        Ok(())
    }
}

/// HTTP request evidence. Header names must be lowercase; order is significant.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Headers {
    /// Uppercase request method.
    pub method: String,
    /// HTTP version: 1.0, 1.1, 2 or 3.
    pub version: String,
    /// Ordered pseudo-headers (values intentionally excluded).
    pub pseudo: Vec<String>,
    /// Ordered ordinary header name/value pairs.
    pub ordinary: Vec<(String, String)>,
}

/// Versioned portable measured reference; hexadecimal wire bytes are authoritative.
/// An absent section means not captured, never an empty successful comparison.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    /// Must be 1.
    pub schema: u32,
    /// Browser identity and acquisition metadata.
    pub provenance: Provenance,
    /// Complete TLS ClientHello handshake or one complete TLS record, hex encoded.
    pub client_hello: Option<String>,
    /// Decrypted HTTP/2 preface and complete first frames, hex encoded.
    pub http2_frames: Option<String>,
    /// Authenticated, reassembled QUIC CRYPTO stream starting at offset zero, hex.
    pub quic_crypto: Option<String>,
    /// Raw transport-parameter extension body, hex. If CRYPTO is present they must agree.
    pub quic_transport_parameters: Option<String>,
    /// HTTP request headers, supplied separately when traffic was encrypted.
    pub headers: Option<Headers>,
    /// Authenticated HTTP/3 streams, if captured and decrypted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http3: Option<crate::verify::h3::Http3>,
    /// Authenticated Initial datagrams for structural first-flight comparison.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_initial: Option<Vec<String>>,
}
impl Reference {
    /// Read bounded schema-1 JSON and validate all wire sections.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_INPUT {
            return Err("reference exceeds size limit".into());
        }
        let value: Self = serde_json::from_slice(bytes).map_err(|_| "invalid reference JSON")?;
        value.fields()?;
        Ok(value)
    }
    /// Pretty machine-readable JSON, after validating the reference.
    pub fn to_json(&self) -> Result<String> {
        self.fields()?;
        serde_json::to_string_pretty(self).map_err(|_| "JSON encoding failed".into())
    }
}

/// Equality policy for a single field. Missing fields remain missing under every policy.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Rule {
    /// Exact equality, including list order.
    #[default]
    Exact,
    /// Exact membership in a bounded set of actually measured samples; no
    /// probabilistic or arbitrary permutation claim is inferred from these.
    ObservedSamples {
        /// Alternative observed values (nonempty; at most 256).
        values: Vec<Value>,
    },
    /// Permuted extension membership with no duplicates and a fixed ordered tail.
    /// PSK (41), when present, must be last even if the tail is empty.
    PermutedExtensions {
        /// Non-random trailing extension IDs, such as a family-specific suffix.
        fixed_tail: Vec<u16>,
    },
    /// Unordered unique parameter IDs. Values are always compared separately.
    UnorderedIds,
    /// Only this byte field is random, with an explicit allowed length range.
    RandomBytes {
        /// Minimum permitted byte count.
        min: usize,
        /// Maximum permitted byte count.
        max: usize,
    },
}

/// Provenance of a single profile claim, independent of capture provenance.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "reason", rename_all = "snake_case")]
pub enum FieldOrigin {
    /// Field was observed in the profile's own source measurement.
    Observed,
    /// Exact measured alternatives with hashed artifact identifiers.
    MeasuredSamples(Vec<String>),
    /// Source or policy derived claim, without its own matching measurement.
    SourceDerived,
    /// Runtime/request value, unavailable until a concrete context is supplied.
    Dynamic(String),
    /// Explicit measurement gap in the profile.
    NotCaptured(String),
}

/// Backend-independent expected fields. Custom browser families can produce this
/// directly without changing the verifier or the Chrome adapter.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expectation {
    /// Must be 1.
    pub schema: u32,
    /// Exact content-addressed profile selection or operator-defined identifier.
    pub profile_id: String,
    /// Expected fields, using the same names as `Reference::fields`.
    pub fields: Fields,
    /// Only named fields receive normalization beyond exact equality.
    pub rules: BTreeMap<String, Rule>,
    /// Observed/derived/dynamic/missing status of each profile claim.
    #[serde(default)]
    pub origins: BTreeMap<String, FieldOrigin>,
    /// Profile-wide acquisition limits and measurement gaps.
    #[serde(default)]
    pub notes: Vec<String>,
}

pub(crate) fn decode(text: &str) -> Result<Vec<u8>> {
    if text.len() > MAX_INPUT * 2 {
        return Err("wire section exceeds size limit".into());
    }
    hex::decode(text).map_err(|_| "invalid hex wire section".into())
}
pub(crate) fn put(f: &mut Fields, name: impl Into<String>, value: impl Serialize) {
    f.insert(
        name.into(),
        serde_json::to_value(value).expect("primitive serialization"),
    );
}
