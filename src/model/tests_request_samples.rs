use super::*;

fn data() -> ProfileData {
    Registry::embedded()
        .get(ProfileId::new(
            Browser::Chrome,
            Version::new(158, 0, 8127, 88),
            Os::Macos,
            Channel::Stable,
        ))
        .unwrap()
        .clone()
        .into_data()
}

fn sample(data: &mut ProfileData, field: &str, value: serde_json::Value) {
    let m = data.measurements.as_mut().unwrap();
    let source = m
        .artifacts
        .iter()
        .find(|a| a.surfaces.iter().any(|s| s == "http2"))
        .unwrap()
        .clone();
    m.field_samples.retain(|f| f.field != field);
    m.field_samples.push(FieldSamples {
        field: field.into(),
        samples: vec![FieldSample {
            value,
            sources: vec![source],
        }],
    });
}

#[test]
fn finite_request_inventory_rejects_identity_forgery_endpoints_and_bad_streams() {
    for (field, value) in [
        (
            "http2.requests.1.headers.user-agent",
            serde_json::json!(["Mozilla/5.0 (Linux) Chrome/1.0"]),
        ),
        (
            "http2.requests.1.headers.sec-ch-ua-platform",
            serde_json::json!(["\"Windows\""]),
        ),
        (
            "http2.requests.1.headers.origin",
            serde_json::json!(["endpoint"]),
        ),
        (
            "http2.requests.1.headers.authorization",
            serde_json::json!(["credential"]),
        ),
        (
            "http2.requests.2.header_order",
            serde_json::json!(["accept"]),
        ),
        (
            "http2.requests.1.pseudo_order",
            serde_json::json!([":method", ":method", ":scheme", ":path"]),
        ),
        ("http2.settings", serde_json::json!([[2, 2]])),
        ("http2.settings", serde_json::json!([[1, 100], [1, 200]])),
    ] {
        let mut data = data();
        sample(&mut data, field, value);
        assert!(Profile::new(data).is_err(), "accepted invalid {field}");
    }
}

#[test]
fn finite_request_values_still_require_their_own_hashed_surface_source() {
    let mut data = data();
    sample(
        &mut data,
        "http2.requests.1.headers.accept",
        serde_json::json!(["text/html"]),
    );
    let m = data.measurements.as_mut().unwrap();
    let field = m
        .field_samples
        .iter_mut()
        .find(|f| f.field == "http2.requests.1.headers.accept")
        .unwrap();
    field.samples[0].sources[0].sha256 = "0".repeat(64);
    assert!(Profile::new(data).is_err());
}

#[test]
fn empty_platform_hint_does_not_assert_a_different_identity() {
    let id = ProfileId::new(
        Browser::Edge,
        Version::new(95, 0, 1020, 40),
        Os::Linux,
        Channel::Stable,
    );
    assert!(super::check::identity_value("sec-ch-ua-platform", "", &id).is_ok());
    assert!(super::check::identity_value("sec-ch-ua-platform", "\"Linux\"", &id).is_ok());
    assert!(super::check::identity_value("sec-ch-ua-platform", "\"macOS\"", &id).is_err());
}

#[test]
fn variable_padding_orders_require_their_own_source_bound_samples() {
    let mut data = Registry::embedded()
        .get(ProfileId::new(
            Browser::Edge,
            Version::new(119, 0, 2151, 97),
            Os::Linux,
            Channel::Stable,
        ))
        .unwrap()
        .clone()
        .into_data();
    assert!(Profile::new(data.clone()).is_ok());
    data.measurements
        .as_mut()
        .unwrap()
        .field_samples
        .retain(|field| field.field != "tls.extension_order_with_grease");
    assert!(Profile::new(data).is_err());
}
