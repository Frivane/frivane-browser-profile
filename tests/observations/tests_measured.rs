use super::*;

fn measured(browser: Browser, version: &str, os: Os, channel: Channel) -> &'static Profile {
    super::observations()
        .get(ProfileId::new(
            browser,
            version.parse().unwrap(),
            os,
            channel,
        ))
        .unwrap()
}

#[test]
fn measured_catalog_is_exact_and_exposes_all_missing_tuples() {
    let registry = super::observations();
    assert_eq!(
        registry.ids().count(),
        serde_json::from_str::<Vec<String>>(include_str!("../../data/index.json"))
            .unwrap()
            .len()
    );
    assert_eq!(registry.coverage().len(), 150);
    let mut total = 0;
    for row in registry.coverage() {
        match row.measured {
            Captured::Observed(ids) => {
                total += ids.len();
                for id in ids {
                    assert_eq!(
                        (id.browser, id.os, id.channel),
                        (row.browser, row.os, row.channel)
                    );
                    assert_eq!(registry.get(id).unwrap().data().schema, 2);
                }
            }
            Captured::NotCaptured(reason) => assert!(!reason.is_empty()),
            _ => panic!("coverage cannot invent a source-derived observation"),
        }
    }
    assert_eq!(total, registry.ids().count());
    for os in [Os::Windows, Os::Android, Os::Ios] {
        for browser in [
            Browser::Chrome,
            Browser::Firefox,
            Browser::Safari,
            Browser::Edge,
            Browser::Opera,
        ] {
            if browser == Browser::Safari && os == Os::Ios {
                continue;
            }
            assert!(registry.latest(browser, os, Channel::Stable).is_err());
            assert!(registry
                .select(
                    ProfileId::new(browser, "160.0".parse().unwrap(), os, Channel::Stable),
                    SelectionPolicy::NearestMeasured
                )
                .is_err());
        }
    }
    assert!(registry
        .latest(Browser::Chrome, Os::Macos, Channel::Beta)
        .is_err());
}

#[test]
fn nearest_selection_is_explicit_dimension_bound_and_reports_delta() {
    let registry = Registry::new(vec![
        measured(Browser::Firefox, "160.0", Os::Macos, Channel::Stable).clone(),
        measured(Browser::Firefox, "153.7.0", Os::Macos, Channel::Esr).clone(),
    ])
    .unwrap();
    let requested = ProfileId::new(
        Browser::Firefox,
        "159.0".parse().unwrap(),
        Os::Macos,
        Channel::Stable,
    );
    assert!(registry.get(requested).is_err());
    assert!(registry.select(requested, SelectionPolicy::Exact).is_err());
    let chosen = registry
        .select(requested, SelectionPolicy::NearestMeasured)
        .unwrap();
    assert_eq!(chosen.profile.id().version.to_string(), "160.0");
    assert_eq!(chosen.report.component_delta, [1, 0, 0, 0]);
    assert!(chosen.report.substituted);
    assert!(!chosen.report.precision_changed);
    let exact = registry
        .select(chosen.profile.id(), SelectionPolicy::NearestMeasured)
        .unwrap();
    assert!(!exact.report.substituted);
    assert_eq!(exact.report.component_delta, [0; 4]);
    let esr = registry
        .select(
            ProfileId {
                channel: Channel::Esr,
                ..requested
            },
            SelectionPolicy::NearestMeasured,
        )
        .unwrap();
    assert_eq!(esr.profile.id().version.to_string(), "153.7.0");
    assert!(esr.report.precision_changed);
    // Legacy adapters cannot become "nearest measured" profiles.
    let legacy = Registry::new(vec![super::chrome::profile()]).unwrap();
    assert!(legacy
        .select(
            ProfileId::new(
                Browser::Chrome,
                Version::new(157, 0, 8103, 38),
                Os::Linux,
                Channel::Stable
            ),
            SelectionPolicy::NearestMeasured
        )
        .is_err());
}

#[test]
fn firefox_stable_and_esr_keep_distinct_tcp_and_quic_values() {
    let ff = measured(Browser::Firefox, "160.0", Os::Macos, Channel::Stable);
    let esr = measured(Browser::Firefox, "153.7.0", Os::Macos, Channel::Esr);
    assert_eq!(ff.tls().key_shares, [0x11ec, 29, 23]);
    assert!(!ff.tls().groups.contains(&256));
    assert!(esr.tls().groups.ends_with(&[256, 257]));
    assert!(!esr.tls().key_shares.contains(&256));
    assert!(!ff.tls().cipher_suites.contains(&0xc00a));
    assert!(esr.tls().cipher_suites.contains(&0xc00a));
    assert_eq!(ff.tls().certificate_compression, [1, 2, 3]);
    assert_eq!(ff.quic().unwrap().tls.certificate_compression, [1, 3, 2]);
    assert_eq!(ff.tls().extension_order, Order::Fixed);
    assert_eq!(ff.tls().grease, GreasePolicy::default());
    let m = ff.measurements().unwrap();
    assert_eq!(m.tcp.x25519_shared_with_hybrid, Captured::Observed(true));
    assert_eq!(m.tcp.record_size_limit, Captured::Observed(Some(16385)));
    let Captured::Observed(requests) = &m.requests else {
        panic!("requests missing")
    };
    assert_eq!(
        requests[0].pseudo_header_order,
        [":method", ":path", ":authority", ":scheme"]
    );
    assert_eq!(
        requests[0].priority,
        Captured::Observed(Some(Priority {
            exclusive: false,
            dependency: 0,
            weight: 41
        }))
    );
    assert_eq!(
        requests[1].priority,
        Captured::Observed(Some(Priority {
            exclusive: false,
            dependency: 0,
            weight: 21
        }))
    );
    assert_eq!(
        requests[0].stream_window_increment,
        Captured::Observed(Some(12451840))
    );
    assert_eq!(m.client_hints, Captured::Observed(vec![]));
    let Captured::Observed(q) = &m.quic else {
        panic!("QUIC missing")
    };
    assert!(q.version_information[0].contains(&0x6b3343cf));
    assert!(q
        .tls
        .extension_orders
        .iter()
        .all(|o| o.ends_with(&[57, 0xfe0d])));
    let Captured::Observed(packets) = &q.first_flight else {
        panic!("flight missing")
    };
    assert_eq!(packets[0].datagram_size, 1252);
    assert!(packets[0].trailing_zero_bytes > 0);
    let Captured::Observed(qesr) = &esr.measurements().unwrap().quic else {
        panic!("ESR QUIC missing")
    };
    assert!(!qesr.version_information[0].contains(&0x6b3343cf));
}

#[test]
fn chromium_differences_and_client_hints_are_from_each_browser() {
    for (browser, version, has_trust_anchors, tag) in [
        (
            Browser::Chrome,
            "157.0.8103.38",
            true,
            b"ORIGNOIP".as_slice(),
        ),
        (Browser::Edge, "157.0.4341.60", false, b"ORIG".as_slice()),
        (Browser::Opera, "140.0.6074.18", true, b"ORIG".as_slice()),
    ] {
        let p = measured(browser, version, Os::Macos, Channel::Stable);
        assert_eq!(
            p.tls().extensions.iter().any(|e| e.id == 0xca34),
            has_trust_anchors
        );
        assert_eq!(
            p.tls().extensions.iter().any(|e| e.id == 0x12e0),
            browser == Browser::Chrome
        );
        assert!(p
            .quic()
            .unwrap()
            .transport_parameters
            .iter()
            .any(|t| t.id == 0x3128 && t.value == ParameterValue::Bytes(tag.into())));
        assert_eq!(
            p.http2().unwrap().headers_priority.as_ref().unwrap().weight,
            255
        );
        let Captured::Observed(hints) = &p.measurements().unwrap().client_hints else {
            panic!("hints missing")
        };
        assert_eq!(hints.len(), 3);
        assert!(hints
            .iter()
            .any(|h| h.name == "sec-ch-ua-platform"
                && h.value == Captured::Observed("\"macOS\"".into())));
    }
}

#[test]
fn missing_surfaces_are_not_support_claims_or_apple_proxy_data() {
    {
        let p = measured(
            Browser::Chrome,
            "120.0.6099.109",
            Os::Macos,
            Channel::Stable,
        );
        let m = p.measurements().unwrap();
        assert!(p.http2().is_none() && p.quic().is_none());
        assert!(p.headers().is_empty());
        assert!(matches!(m.http2, Captured::NotCaptured(_)));
        assert!(matches!(m.quic, Captured::NotCaptured(_)));
        assert!(matches!(m.client_hints, Captured::NotCaptured(_)));
    }
    let safari = measured(Browser::Safari, "26.3.1", Os::Macos, Channel::Stable);
    assert_eq!(safari.tls().certificate_compression, [1]);
    assert_eq!(
        safari
            .tls()
            .signature_algorithms
            .iter()
            .filter(|n| **n == 0x0805)
            .count(),
        2
    );
    assert!(safari.tls().cipher_suites.contains(&0xc008));
    assert_eq!(safari.tls().ech, Ech::Disabled);
    assert!(safari.tls().alps.is_none());
}

#[cfg(feature = "serde")]
#[test]
fn draft_and_standard_quic_transport_extensions_cannot_both_be_claimed() {
    let p = measured(Browser::Opera, "75.0.3969.250", Os::Macos, Channel::Stable);
    let mut data = p.clone().into_data();
    // Isolate core validation from the independent finite measurement checks.
    data.schema = 1;
    data.measurements = None;
    assert!(Profile::new(data.clone()).is_ok());
    let extensions = &mut data.quic.as_mut().unwrap().tls.extensions;
    let mut alias = extensions.iter().find(|e| e.id == 0xffa5).unwrap().clone();
    alias.id = 57;
    extensions.push(alias);
    let error = Profile::new(data).unwrap_err().to_string();
    assert!(error.contains("transport extension"), "{error}");
}

#[test]
fn measurements_round_trip_and_reject_unbound_or_contradictory_data() {
    for id in super::observations().ids() {
        let p = super::observations().get(id).unwrap();
        let json = serde_json::to_string(p).unwrap();
        assert_eq!(serde_json::from_str::<Profile>(&json).unwrap(), *p);
        assert!(!json.to_lowercase().contains("aegis"));
        assert!(!json.contains("127.0.0.1"));
        let mut d = p.clone().into_data();
        d.measurements.as_mut().unwrap().artifacts[0].sha256 = "not a hash".into();
        assert!(Profile::new(d).is_err());
        let mut d = p.clone().into_data();
        d.measurements = None;
        assert!(Profile::new(d).is_err());
    }
    let p = measured(Browser::Firefox, "160.0", Os::Macos, Channel::Stable);
    let mut value = serde_json::to_value(p).unwrap();
    value["measurements"]["tcp"]["unexpected"] = true.into();
    assert!(serde_json::from_value::<Profile>(value).is_err());
    let mut d = p.clone().into_data();
    d.measurements
        .as_mut()
        .unwrap()
        .tcp
        .key_share_lengths
        .clear();
    assert!(Profile::new(d).is_err());
}

#[test]
fn nearest_uses_all_components_precision_and_deterministic_ties() {
    let original = measured(Browser::Firefox, "160.0", Os::Macos, Channel::Stable);
    let profiles = ["160.0.0", "160.0.2"]
        .into_iter()
        .map(|version| {
            let mut d = original.clone().into_data();
            d.id.version = version.parse().unwrap();
            d.provenance.version = d.id.version;
            Profile::new(d).unwrap()
        })
        .collect();
    let registry = Registry::new(profiles).unwrap();
    let id = ProfileId {
        version: "160.0.1".parse().unwrap(),
        ..original.id()
    };
    let chosen = registry
        .select(id, SelectionPolicy::NearestMeasured)
        .unwrap();
    assert_eq!(chosen.report.selected.version.to_string(), "160.0.0");
    assert_eq!(chosen.report.component_delta, [0, 0, -1, 0]);
    let id = ProfileId {
        version: Version::new(u32::MAX, u32::MAX, u32::MAX, u32::MAX),
        ..id
    };
    assert!(registry
        .select(id, SelectionPolicy::NearestMeasured)
        .is_ok());
    let legacy = Registry::new(vec![super::chrome::profile()]).unwrap();
    assert!(legacy
        .coverage()
        .iter()
        .all(|r| matches!(r.measured, Captured::NotCaptured(_))));
}

#[test]
fn original_fixture_hashes_match_source_receipts() {
    use sha2::{Digest, Sha256};
    let p = measured(Browser::Chrome, "157.0.8103.38", Os::Linux, Channel::Stable);
    for (name, raw) in [
        (
            "fixtures/chrome-157-tcp-clienthellos-sni.hex",
            include_bytes!("../../fixtures/chrome-157-tcp-clienthellos-sni.hex").as_slice(),
        ),
        (
            "fixtures/chrome-157-tcp-clienthellos.hex",
            include_bytes!("../../fixtures/chrome-157-tcp-clienthellos.hex").as_slice(),
        ),
    ] {
        let artifact = p
            .measurements()
            .unwrap()
            .artifacts
            .iter()
            .find(|a| a.file == name)
            .unwrap();
        assert_eq!(artifact.sha256, format!("{:x}", Sha256::digest(raw)));
    }
    let ff = measured(Browser::Firefox, "160.0", Os::Macos, Channel::Stable);
    assert_eq!(
        ff.measurements().unwrap().artifacts[0].sha256,
        "61ba0c38750712c7243a814a131cf12ccf535cf6caad07a3fe368fc831f1266f"
    );
    let edge = measured(Browser::Edge, "157.0.4341.60", Os::Macos, Channel::Stable);
    assert_eq!(
        edge.measurements()
            .unwrap()
            .artifacts
            .iter()
            .find(|artifact| artifact.file == "line/fixtures/edge-157.0.4341.60-tcp-sni.hex")
            .unwrap()
            .sha256,
        "9a61d7737f6ae005c5bfb9c094876f8cc53030b413969a5fc4a5ed465282d47b"
    );
}

#[test]
fn finite_field_samples_require_bound_sources_and_protocol_fields() {
    let p = measured(Browser::Edge, "157.0.4341.60", Os::Macos, Channel::Stable);
    let m = p.measurements().unwrap();
    let flight = m
        .field_samples
        .iter()
        .find(|f| f.field == "quic.initial.first_flight")
        .unwrap();
    assert_eq!(
        flight
            .samples
            .iter()
            .filter(|sample| sample.sources.iter().any(|source| source
                .file
                .starts_with("verification/fixtures/lines/edge-157.0.4341.60-")))
            .count(),
        10
    );
    assert!(flight.samples.iter().all(|s| !s.sources.is_empty()));
    let mut d = p.clone().into_data();
    d.measurements.as_mut().unwrap().field_samples[0].samples[0]
        .sources
        .clear();
    assert!(Profile::new(d).is_err());
    let mut d = p.clone().into_data();
    d.measurements.as_mut().unwrap().field_samples[0].field = "identity.version".into();
    assert!(Profile::new(d).is_err());
    let mut d = p.clone().into_data();
    d.measurements.as_mut().unwrap().field_samples[0].samples[0].sources[0].sha256 = "1".repeat(64);
    assert!(Profile::new(d).is_err());
    let mut d = p.clone().into_data();
    d.measurements.as_mut().unwrap().field_samples[0].samples[0].value =
        serde_json::json!({"wrong_type":true});
    assert!(Profile::new(d).is_err());
}
