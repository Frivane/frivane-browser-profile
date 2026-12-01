//! Schema-v2 measurement details. Samples describe observations, not random laws.
use super::*;

/// An original capture or analysis artifact, retained outside the package.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    /// Relative, neutral artifact identifier; never a host or absolute path.
    pub file: String,
    /// SHA-256 of the original file bytes, lowercase hexadecimal.
    pub sha256: String,
    /// Surfaces supported by this artifact: tcp, http2, quic or identity.
    pub surfaces: Vec<String>,
}

/// Measurements of one TLS surface, including GREASE positions.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsMeasurement {
    /// Distinct observed extension orders; 0x0a0a represents any TLS GREASE ID.
    pub extension_orders: Vec<Vec<u16>>,
    /// Key share group and encoded public key length, including normalized GREASE.
    pub key_share_lengths: Vec<(u16, u16)>,
    /// Observed (KDF, AEAD, encapsulated-key length, payload length) tuples.
    /// An empty observed list means the extension was absent.
    pub ech_shapes: Captured<Vec<(u16, u16, u16, u16)>>,
    /// Distinct observed ECH extension lengths, empty when absent.
    pub ech_extension_lengths: Vec<u16>,
    /// Distinct observed KDF/AEAD pairs, empty when absent.
    pub ech_kdf_aead: Vec<(u16, u16)>,
    /// Record size limit; observed None means absent from the offer.
    pub record_size_limit: Captured<Option<u16>>,
    /// Delegated credential signature schemes, in wire order.
    pub delegated_credentials: Captured<Vec<u16>>,
    /// Whether the X25519 share equals the hybrid share's X25519 component.
    pub x25519_shared_with_hybrid: Captured<bool>,
    /// Scope of these samples, including SNI and resumption limitations.
    pub scope: String,
}

/// One measured request shape. Header position is significant.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestMeasurement {
    /// navigation, fetch_post or image, within the documented capture mode.
    pub kind: String,
    /// Request stream identifier actually observed.
    pub stream_id: u32,
    /// Ordered pseudo-header names; endpoint-dependent values are not retained.
    pub pseudo_header_order: Vec<String>,
    /// Ordered ordinary headers; endpoint-dependent values are explicitly dynamic.
    pub headers: Vec<Header>,
    /// HEADERS priority; observed None means absent.
    pub priority: Captured<Option<Priority>>,
    /// Stream WINDOW_UPDATE; observed None means absent on this captured request.
    pub stream_window_increment: Captured<Option<u32>>,
}

/// Structural frame data without payload, endpoint or connection identifiers.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InitialFrame {
    /// CRYPTO fragment in observed emission order.
    Crypto {
        /// Offset within the handshake stream.
        offset: u64,
        /// Fragment length.
        length: u64,
    },
    /// Consecutive padding octets inside the packet.
    Padding {
        /// Number of octets.
        length: u64,
    },
    /// PING frame.
    Ping,
}

/// An Initial packet from a bounded observed client datagram prefix.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitialPacket {
    /// Zero-based datagram index in this representative flight sample.
    pub datagram: u32,
    /// Complete UDP datagram size.
    pub datagram_size: u32,
    /// Destination connection ID length; ID bytes are deliberately omitted.
    pub dcid_length: u8,
    /// Source connection ID length.
    pub scid_length: u8,
    /// Decoded packet number.
    pub packet_number: u64,
    /// Encoded packet number width.
    pub packet_number_length: u8,
    /// QUIC version from the Initial long header.
    pub version: u32,
    /// Token length in the Initial header.
    pub token_length: u32,
    /// Decoded reserved bits.
    pub reserved_bits: u8,
    /// Frames in wire order.
    pub frames: Vec<InitialFrame>,
    /// Zero padding outside the packet; distinct from PADDING frames.
    pub trailing_zero_bytes: u32,
}

/// Additional measured QUIC structure, with explicit missing H3 data.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicMeasurement {
    /// TLS observations from this transport, not copied from TCP.
    pub tls: TlsMeasurement,
    /// Distinct observed TP orders. GREASE IDs stay numeric, not discarded.
    pub transport_orders: Vec<Vec<u64>>,
    /// Observed GREASE TP IDs and encoded body lengths; bodies are not retained.
    pub grease_parameters: Captured<Vec<(u64, u16)>>,
    /// Observed QUIC version-information entries; GREASE versions use 0x0a0a0a0a.
    pub version_information: Vec<Vec<u32>>,
    /// Representative datagram prefix through the complete ClientHello; no inferred retry timing or distribution.
    pub first_flight: Captured<Vec<InitialPacket>>,
    /// Whether first-flight timing was measured.
    pub timing: Captured<Vec<u64>>,
}

/// Schema-v2 evidence and missing-surface states.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Measurements {
    /// Audited finite observations omitted by the original schema-v2 projection.
    /// Each alternative names its own hashed measurement; no wildcard values.
    #[serde(default)]
    pub field_samples: Vec<FieldSamples>,
    /// Original source artifacts, with exact hashes.
    pub artifacts: Vec<Artifact>,
    /// OS version and architecture recorded during capture.
    pub environment: String,
    /// Headless, headed, or fixture-only; this is not a deployment attestation.
    pub mode: String,
    /// TCP TLS observations.
    pub tcp: TlsMeasurement,
    /// HTTP/2 request shapes, or an explicit reason they were not captured.
    pub requests: Captured<Vec<RequestMeasurement>>,
    /// Missing HTTP/2 surface reason, or observed unit if measured.
    pub http2: Captured<()>,
    /// QUIC observations or explicit missing-capture reason.
    pub quic: Captured<QuicMeasurement>,
    /// Client Hints in navigation header order; observed empty means absent.
    pub client_hints: Captured<Vec<Header>>,
    /// H3 SETTINGS scope, even when QUIC itself was not measured.
    pub http3: Captured<Vec<Setting>>,
}

/// Finite wire-field alternatives from the exact profile's measurement population.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldSamples {
    /// Stable dotted protocol field name; identity keys and endpoint/credential values are excluded.
    pub field: String,
    /// Distinct alternatives with acquisition sources, never a probability law.
    pub samples: Vec<FieldSample>,
}

/// One measured value and the artifacts that establish it.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldSample {
    /// Protocol scalar, ordered array or structural packet value.
    pub value: serde_json::Value,
    /// Hashed source artifacts for this specific value.
    pub sources: Vec<Artifact>,
}
