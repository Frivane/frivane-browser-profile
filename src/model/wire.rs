/// A field is measured, connection-dependent, or explicitly unavailable.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(
    tag = "status",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Observation<T> {
    /// Exact observed value.
    Observed(T),
    /// Value preserved from source data or policy, without a matching capture.
    SourceDerived(T),
    /// Supplied by the connection or request, described by this field.
    Dynamic(String),
    /// Missing measurement, with a nonempty reason. Never an inferred default.
    NotCaptured(String),
}

/// Compatibility shorthand for field observation/provenance states.
pub type Captured<T> = Observation<T>;

/// Placement and insertion policy for GREASE, separate from real code points.
#[derive(Clone, Debug, Eq, PartialEq, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GreasePolicy {
    /// Insert a GREASE cipher before the real cipher list.
    pub cipher: bool,
    /// Number of GREASE extensions (zero or two, bracketing permuted entries).
    pub extensions: u8,
    /// Insert GREASE in supported groups.
    pub group: bool,
    /// Insert GREASE in supported versions.
    pub version: bool,
    /// Insert GREASE in key shares.
    pub key_share: bool,
    /// Insert GREASE in signature algorithms.
    pub signature_algorithm: bool,
}

/// Ordering semantics of the associated list.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(
    tag = "kind",
    content = "reason",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Order {
    /// The list is in exact wire order.
    Fixed,
    /// Entries are permuted for each connection; list order is a representative.
    Permuted,
    /// Entries before the listed tail are permuted; the tail stays in this order.
    PermutedWithFixedTail(Vec<u16>),
    /// No measurement of ordering is available.
    NotCaptured(String),
}

/// One non-GREASE extension, including its conditional presence.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extension {
    /// TLS extension wire code point.
    pub id: u16,
    /// Present only when the connection has a DNS server name (SNI).
    pub requires_server_name: bool,
    /// Exact body when known; runtime fields must remain explicitly dynamic.
    pub body: Captured<Vec<u8>>,
}

/// ECH behavior, without inventing a real ECH configuration.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ech {
    /// No ECH extension.
    Disabled,
    /// GREASE ECH, not a real encrypted ClientHello.
    Grease,
    /// Real ECH configuration must be supplied by the caller.
    Configured,
}

/// ALPS code point and application protocol offer.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alps {
    /// ALPS extension code point (17513 or 17613).
    pub codepoint: u16,
    /// Application protocols in offer order; must also occur in ALPN.
    pub protocols: Vec<String>,
}

/// Backend-neutral ClientHello; all lists preserve order unless explicitly marked.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientHello {
    /// Cipher suites in wire order, excluding GREASE.
    pub cipher_suites: Vec<u16>,
    /// Supported TLS versions in offer order, excluding GREASE.
    pub supported_versions: Vec<u16>,
    /// Named groups in wire order, excluding GREASE.
    pub groups: Vec<u16>,
    /// Key share groups in offer order, excluding GREASE.
    pub key_shares: Vec<u16>,
    /// Signature schemes in wire order, excluding GREASE.
    pub signature_algorithms: Vec<u16>,
    /// Certificate compression algorithm code points in wire order.
    pub certificate_compression: Vec<u16>,
    /// Non-GREASE extensions; optional SNI is represented explicitly.
    pub extensions: Vec<Extension>,
    /// Extension ordering policy.
    pub extension_order: Order,
    /// ALPN protocol names in wire order.
    pub alpn: Vec<String>,
    /// GREASE insertion policy.
    pub grease: GreasePolicy,
    /// ECH policy.
    pub ech: Ech,
    /// ALPS offer, if present.
    pub alps: Option<Alps>,
}

/// One ordered protocol setting, for HTTP/2 or HTTP/3.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    /// Wire setting identifier.
    pub id: u64,
    /// Wire setting value.
    pub value: u64,
}

/// HTTP/2 request priority (wire weight, not weight plus one).
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Priority {
    /// Exclusive dependency flag.
    pub exclusive: bool,
    /// Stream dependency (31 bits).
    pub dependency: u32,
    /// Encoded wire weight octet.
    pub weight: u8,
}

/// HTTP/2 connection and request profile.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Http2 {
    /// SETTINGS in wire order.
    pub settings: Vec<Setting>,
    /// Connection WINDOW_UPDATE increment.
    pub connection_window_increment: u32,
    /// HEADERS priority, if sent.
    pub headers_priority: Option<Priority>,
    /// Pseudo-header order for this request shape.
    pub pseudo_header_order: Vec<String>,
}

/// QUIC transport parameter value, preserving integer versus opaque encodings.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ParameterValue {
    /// QUIC variable-length integer.
    Integer(u64),
    /// Exact opaque parameter body.
    Bytes(Vec<u8>),
    /// Runtime bytes omitted from a structural measurement (for example a CID).
    Dynamic(String),
    /// Parameter body was not captured; the reason is mandatory.
    NotCaptured(String),
}

/// A QUIC transport parameter; absence is distinct from a zero value.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportParameter {
    /// Parameter wire identifier.
    pub id: u64,
    /// Parameter value.
    pub value: ParameterValue,
}

/// QUIC/HTTP3 data accompanying a QUIC ClientHello.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quic {
    /// QUIC TLS ClientHello, separate from the TCP offer.
    pub tls: ClientHello,
    /// Captured non-GREASE transport parameters.
    pub transport_parameters: Vec<TransportParameter>,
    /// Ordering of transport parameters.
    pub transport_order: Order,
    /// Legacy endpoint choices preserved without dropping any baseline field.
    /// `None` for profiles that have no legacy endpoint recipe.
    pub legacy_recipe: Option<super::super::QuicTransport>,
    /// HTTP/3 SETTINGS; missing capture must be explicit.
    pub http3_settings: Captured<Vec<Setting>>,
}

/// One ordinary HTTP header. Vector position is emission order.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    /// Lowercase header name.
    pub name: String,
    /// Measured value, a request-dependent value, or a missing capture.
    pub value: Captured<String>,
}
