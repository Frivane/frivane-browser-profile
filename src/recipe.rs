use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
/// Optional QUIC transport parameters and endpoint choices.
pub struct QuicTransport {
    #[serde(default)]
    /// Whether transport settings must be applied.
    pub apply: bool,
    #[serde(default)]
    /// Initial connection data limit in bytes.
    pub initial_max_data: Option<u64>,
    #[serde(default)]
    /// Initial per-stream data limit in bytes.
    pub initial_max_stream_data: Option<u64>,
    #[serde(default)]
    /// Initial bidirectional stream limit.
    pub initial_max_streams_bidi: Option<u64>,
    #[serde(default)]
    /// Initial unidirectional stream limit.
    pub initial_max_streams_uni: Option<u64>,
    #[serde(default)]
    /// Idle timeout in milliseconds, when specified.
    pub max_idle_timeout_ms: Option<u64>,
    #[serde(default)]
    /// Maximum acknowledgment delay in milliseconds, when present.
    pub max_ack_delay_ms: Option<u64>,
    /// Optional extra-parameter recipe data. No endpoint policy is filled
    /// implicitly; this DTO does not qualify a browser measurement.
    #[serde(default)]
    pub max_datagram_frame_size: Option<u64>,
    #[serde(default)]
    /// Whether to send version information.
    pub version_information: Option<bool>,
    #[serde(default)]
    /// Whether to GREASE version information.
    pub version_information_grease: Option<bool>,
    /// Empty string explicitly means that this parameter is absent.
    #[serde(default)]
    pub google_connection_options: Option<String>,
    #[serde(default)]
    /// Whether to GREASE the QUIC fixed bit.
    pub grease_quic_bit: Option<bool>,
    #[serde(default)]
    /// Source connection ID length in bytes.
    pub source_connection_id_length: Option<u8>,
    #[serde(default)]
    /// Whether to retain the active connection ID limit parameter.
    pub retain_active_connection_id_limit: Option<bool>,
    #[serde(default)]
    /// Whether to retain the minimum acknowledgment delay parameter.
    pub retain_min_ack_delay: Option<bool>,
    #[serde(default)]
    /// Whether to retain the Google initial RTT parameter.
    pub retain_google_initial_rtt: Option<bool>,
    /// Makes an absent `max_ack_delay_ms` an explicit measured decision.
    #[serde(default)]
    pub max_ack_delay_present: Option<bool>,
}

impl QuicTransport {
    /// Whether every transport policy field is explicitly populated.
    /// Completeness does not qualify a measurement or backend behavior.
    pub fn has_complete_recipe(&self) -> bool {
        self.apply
            && self.initial_max_data.is_some()
            && self.initial_max_stream_data.is_some()
            && self.initial_max_streams_bidi.is_some()
            && self.initial_max_streams_uni.is_some()
            && self.max_idle_timeout_ms.is_some()
            && self.max_datagram_frame_size.is_some()
            && self.version_information.is_some()
            && self.version_information_grease.is_some()
            && self.google_connection_options.is_some()
            && self.grease_quic_bit.is_some()
            && self.source_connection_id_length.is_some()
            && self.retain_active_connection_id_limit.is_some()
            && self.retain_min_ack_delay.is_some()
            && self.retain_google_initial_rtt.is_some()
            && self.max_ack_delay_present.is_some()
            && self.max_ack_delay_present != Some(self.max_ack_delay_ms.is_none())
    }
}

pub(crate) fn validate_transport_recipe(transport: &QuicTransport) -> Result<(), String> {
    let has_any = transport.max_datagram_frame_size.is_some()
        || transport.version_information.is_some()
        || transport.version_information_grease.is_some()
        || transport.google_connection_options.is_some()
        || transport.grease_quic_bit.is_some()
        || transport.source_connection_id_length.is_some()
        || transport.retain_active_connection_id_limit.is_some()
        || transport.retain_min_ack_delay.is_some()
        || transport.retain_google_initial_rtt.is_some()
        || transport.max_ack_delay_present.is_some();
    if !has_any {
        return Ok(());
    }
    if !transport.has_complete_recipe() {
        return Err("incomplete QUIC transport and endpoint recipe".into());
    }
    let datagram = transport.max_datagram_frame_size.expect("complete recipe");
    if datagram > 65_536 {
        return Err("QUIC datagram recipe exceeds the vendored stack bound".into());
    }
    let cid_len = transport
        .source_connection_id_length
        .expect("complete recipe");
    if cid_len != 0 && !(8..=20).contains(&cid_len) {
        return Err("QUIC source CID length must be zero or 8..20".into());
    }
    if transport.version_information_grease == Some(true)
        && transport.version_information != Some(true)
    {
        return Err("QUIC version grease requires version_information".into());
    }
    if transport.max_ack_delay_present == Some(transport.max_ack_delay_ms.is_none()) {
        return Err("QUIC max_ack_delay presence contradicts its measured value".into());
    }
    let options = transport
        .google_connection_options
        .as_ref()
        .expect("complete recipe");
    if options.len() > 32
        || !options.len().is_multiple_of(4)
        || !options
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
    {
        return Err("invalid QUIC connection-options recipe".into());
    }
    Ok(())
}
