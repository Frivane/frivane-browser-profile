use super::*;

fn bundled() -> &'static Profile {
    static PROFILE: std::sync::OnceLock<Profile> = std::sync::OnceLock::new();
    PROFILE.get_or_init(super::chrome::profile)
}

#[test]
fn exact_registry_never_falls_back() {
    let registry = Registry::new(vec![bundled().clone()]).unwrap();
    for (browser, os, channel, version) in [
        (
            Browser::Chrome,
            Os::Linux,
            Channel::Stable,
            Version::new(158, 0, 8127, 18),
        ),
        (
            Browser::Chrome,
            Os::Macos,
            Channel::Stable,
            bundled().id().version,
        ),
        (
            Browser::Chrome,
            Os::Windows,
            Channel::Stable,
            bundled().id().version,
        ),
        (
            Browser::Chrome,
            Os::Android,
            Channel::Stable,
            bundled().id().version,
        ),
        (
            Browser::Chrome,
            Os::Ios,
            Channel::Stable,
            bundled().id().version,
        ),
        (
            Browser::Firefox,
            Os::Linux,
            Channel::Stable,
            "160.0".parse().unwrap(),
        ),
        (
            Browser::Safari,
            Os::Macos,
            Channel::Stable,
            "26.3.1".parse().unwrap(),
        ),
        (
            Browser::Edge,
            Os::Linux,
            Channel::Stable,
            bundled().id().version,
        ),
        (
            Browser::Opera,
            Os::Linux,
            Channel::Stable,
            bundled().id().version,
        ),
        (
            Browser::Chrome,
            Os::Linux,
            Channel::Beta,
            bundled().id().version,
        ),
    ] {
        let requested = ProfileId::new(browser, version, os, channel);
        assert_eq!(
            registry.get(requested),
            Err(ProfileError::Unavailable {
                requested,
                nearest: vec![bundled().id()]
            })
        );
    }
    assert_eq!(
        registry
            .latest(Browser::Chrome, Os::Linux, Channel::Stable)
            .unwrap(),
        bundled()
    );
    assert!(registry
        .latest(Browser::Chrome, Os::Macos, Channel::Stable)
        .is_err());
}

#[test]
fn latest_orders_numerically_and_respects_dimensions() {
    let mut profiles = Vec::new();
    for (version, os, channel) in [
        ("9.0.0.0", Os::Linux, Channel::Stable),
        ("10.0.0.0", Os::Linux, Channel::Stable),
        ("99.0.0.0", Os::Macos, Channel::Stable),
        ("100.0.0.0", Os::Linux, Channel::Beta),
    ] {
        let mut data = bundled().clone().into_data();
        data.id.version = version.parse().unwrap();
        data.id.os = os;
        data.id.channel = channel;
        data.provenance.version = data.id.version;
        data.provenance.os = os;
        for h in &mut data.headers {
            h.value =
                Captured::NotCaptured("Synthetic selection test has no identity capture".into());
        }
        profiles.push(Profile::new(data).unwrap());
    }
    let registry = Registry::new(profiles).unwrap();
    assert_eq!(
        registry
            .latest(Browser::Chrome, Os::Linux, Channel::Stable)
            .unwrap()
            .id()
            .version
            .to_string(),
        "10.0.0.0"
    );
    let requested = ProfileId::new(
        Browser::Chrome,
        Version::new(11, 0, 0, 0),
        Os::Linux,
        Channel::Stable,
    );
    let Err(ProfileError::Unavailable { nearest, .. }) = registry.get(requested) else {
        panic!("must refuse")
    };
    assert_eq!(nearest[0].version.to_string(), "10.0.0.0");
    assert_eq!(nearest[1].version.to_string(), "9.0.0.0");
    assert!(Registry::new(vec![bundled().clone(), bundled().clone()]).is_err());
    assert!(Registry::new(vec![]).unwrap().get(requested).is_err());
}

#[test]
fn versions_are_canonical_and_precision_is_identity() {
    for bad in [
        "",
        "1",
        "01.0",
        "1.00",
        "1.0.",
        "1.2.3.4.5",
        "1.-2",
        "1.4294967296",
        "１.0",
    ] {
        assert!(bad.parse::<Version>().is_err(), "{bad}");
    }
    for value in ["160.0", "26.3.1", "157.0.8103.38"] {
        assert_eq!(value.parse::<Version>().unwrap().to_string(), value);
    }
    assert_ne!("1.0".parse::<Version>().unwrap(), "1.0.0".parse().unwrap());
}

#[track_caller]
fn rejects(change: impl FnOnce(&mut ProfileData)) {
    let mut data = bundled().clone().into_data();
    change(&mut data);
    assert!(Profile::new(data).is_err());
}

#[test]
fn rejects_incoherent_protocols_and_provenance() {
    rejects(|d| d.provenance.source.clear());
    rejects(|d| {
        d.id.version = Version::new(158, 0, 0, 0);
        d.provenance.version = d.id.version;
    });
    rejects(|d| {
        d.id.os = Os::Macos;
        d.provenance.os = d.id.os;
    });
    rejects(|d| d.provenance.measured_on = "2026-02-29".into());
    rejects(|d| d.provenance.os = Os::Macos);
    rejects(|d| d.provenance.version = Version::new(158, 0, 0, 0));
    rejects(|d| d.http2 = None);
    rejects(|d| {
        d.quic = None;
        d.tls.alpn.push("h3".into());
    });
    rejects(|d| d.quic.as_mut().unwrap().tls.alpn = vec!["h2".into()]);
    rejects(|d| d.tls.key_shares.push(0x0019));
    rejects(|d| d.tls.alps.as_mut().unwrap().protocols.push("h3".into()));
    rejects(|d| d.tls.extensions.retain(|e| e.id != 0xfe0d));
    rejects(|d| d.tls.extensions.push(d.tls.extensions[0].clone()));
    rejects(|d| d.tls.cipher_suites.push(0x1a1a));
    rejects(|d| d.tls.grease.extensions = 1);
    rejects(|d| {
        d.quic
            .as_mut()
            .unwrap()
            .transport_parameters
            .iter_mut()
            .find(|p| p.id == 4)
            .unwrap()
            .value = ParameterValue::Integer(1)
    });
    rejects(|d| {
        d.quic
            .as_mut()
            .unwrap()
            .transport_parameters
            .push(TransportParameter {
                id: 1 << 62,
                value: ParameterValue::Integer(0),
            })
    });
    rejects(|d| {
        d.quic.as_mut().unwrap().http3_settings =
            Captured::Observed(vec![Setting { id: 2, value: 0 }])
    });
    rejects(|d| d.headers[0].value = Captured::Observed("bad\r\nvalue".into()));
    rejects(|d| d.headers[0].name = "Uppercase".into());
    rejects(|d| {
        d.http2.as_mut().unwrap().settings.push(Setting {
            id: 4,
            value: 1 << 31,
        })
    });
    rejects(|d| {
        d.http2
            .as_mut()
            .unwrap()
            .pseudo_header_order
            .pop()
            .map(|_| ())
            .unwrap()
    });
}

#[cfg(feature = "serde")]
#[test]
fn stable_serialization_validates_on_read_and_refuses_unknown_fields() {
    let profile = bundled();
    let json = serde_json::to_string(profile).unwrap();
    assert!(json.starts_with("{\"schema\":1,\"id\":{\"browser\":\"chrome\",\"version\":\"157.0.8103.38\",\"os\":\"linux\",\"channel\":\"stable\"}"));
    assert_eq!(serde_json::from_str::<Profile>(&json).unwrap(), *profile);
    assert_eq!(
        serde_json::to_string(&serde_json::from_str::<Profile>(&json).unwrap()).unwrap(),
        json
    );
    let mut value = serde_json::to_value(profile).unwrap();
    value["schema"] = 2.into();
    assert!(serde_json::from_value::<Profile>(value.clone()).is_err());
    value["schema"] = 1.into();
    value["unexpected"] = true.into();
    assert!(serde_json::from_value::<Profile>(value.clone()).is_err());
    value.as_object_mut().unwrap().remove("unexpected");
    value["tls"]["alpn"] = serde_json::json!(["h3"]);
    assert!(serde_json::from_value::<Profile>(value).is_err());
    assert!(serde_json::from_str::<ProfileId>(
        r#"{"browser":"chrome","version":"157.0.8103.38","channel":"stable"}"#
    )
    .is_err());
}
