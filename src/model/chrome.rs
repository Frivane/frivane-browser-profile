use super::*;
pub(super) fn profile() -> Profile {
    let mut d = Registry::embedded()
        .get(ProfileId::new(
            Browser::Chrome,
            "157.0.8103.38".parse().unwrap(),
            Os::Linux,
            Channel::Stable,
        ))
        .unwrap()
        .clone()
        .into_data();
    d.schema = 1;
    d.measurements = None;
    d.quic.as_mut().unwrap().legacy_recipe = Some(crate::QuicTransport {
        apply: true,
        initial_max_data: Some(15728640),
        initial_max_stream_data: Some(6291456),
        initial_max_streams_bidi: Some(100),
        initial_max_streams_uni: Some(103),
        max_idle_timeout_ms: Some(30000),
        max_ack_delay_ms: None,
        max_datagram_frame_size: Some(65536),
        version_information: Some(true),
        version_information_grease: Some(true),
        google_connection_options: Some("ORIGNOIP".into()),
        grease_quic_bit: Some(false),
        source_connection_id_length: Some(0),
        retain_active_connection_id_limit: Some(false),
        retain_min_ack_delay: Some(false),
        retain_google_initial_rtt: Some(true),
        max_ack_delay_present: Some(false),
    });
    Profile::new(d).unwrap()
}
