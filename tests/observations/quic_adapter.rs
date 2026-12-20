use frivane_browser_profile::{
    quic_adapter::{to_recipe, EndpointChoices},
    Browser, Channel, Os, QuicTransport, Registry,
};
fn choices() -> EndpointChoices {
    EndpointChoices {
        initial_mtu: 1250,
        initial_rtt_ms: 100,
        initial_destination_connection_id_length: 8,
        transport: QuicTransport {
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
        },
    }
}
#[test]
fn data_conversion_preserves_measured_limits_and_discloses_policy() {
    let profile = Registry::embedded()
        .get(frivane_browser_profile::ProfileId::new(
            Browser::Chrome,
            "157.0.8103.38".parse().unwrap(),
            Os::Macos,
            Channel::Stable,
        ))
        .unwrap();
    let recipe = to_recipe(profile, &choices()).unwrap();
    let parsed: toml::Value = toml::from_str(&recipe.toml).unwrap();
    assert_eq!(parsed["measured_chrome"].as_str(), Some("157.0.8103.38"));
    assert_eq!(
        parsed["quic"]["transport"]["initial_max_data"].as_integer(),
        Some(15728640)
    );
    assert_eq!(parsed["quic"]["alpn"][0].as_str(), Some("h3"));
    assert!(!recipe.limitations.is_empty());
    let mut changed = choices();
    changed.transport.initial_max_data = Some(15728641);
    assert!(to_recipe(profile, &changed).is_err());
    changed = choices();
    changed.initial_destination_connection_id_length = 0;
    assert!(to_recipe(profile, &changed).is_err());
    let firefox = super::observations()
        .latest(Browser::Firefox, Os::Macos, Channel::Stable)
        .unwrap();
    assert!(to_recipe(firefox, &choices()).is_err());
}
