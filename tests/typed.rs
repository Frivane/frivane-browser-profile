#![cfg(feature = "verify")]
use frivane_browser_profile::verify::{adapter::typed, verify, FieldOrigin, Reference, Status};
use frivane_browser_profile::{Browser, Channel, Os, Profile, ProfileId, Registry, Version};
fn profile() -> &'static Profile {
    Registry::embedded()
        .get(ProfileId::new(
            Browser::Chrome,
            Version::new(157, 0, 8103, 38),
            Os::Linux,
            Channel::Stable,
        ))
        .unwrap()
}
#[test]
fn public_typed_profile_keeps_source_status_and_measurement_gaps() {
    let e = typed::profile(profile(), false).unwrap();
    let r = Reference::from_json(include_bytes!("fixtures/chrome157-tcp.json")).unwrap();
    let report = verify(&e, &r).unwrap();
    assert!(!report.has_mismatch(), "{}", report.text());
    assert!(matches!(
        e.origins["http3.settings"],
        FieldOrigin::NotCaptured(_)
    ));
    assert!(profile().measurements().is_some());
    assert!(!report.complete_match());
    assert!(!report.profile_notes.is_empty());
    assert!(Registry::embedded()
        .get(ProfileId::new(
            Browser::Chrome,
            Version::new(157, 0, 8103, 38),
            Os::Macos,
            Channel::Stable
        ))
        .is_ok());
}
#[test]
fn typed_cipher_and_settings_mutations_are_rejected_by_measurement() {
    let mut data = profile().clone().into_data();
    data.tls.cipher_suites.swap(0, 1);
    let changed = Profile::new(data).unwrap();
    let r = Reference::from_json(include_bytes!("fixtures/chrome157-tcp.json")).unwrap();
    let report = verify(&typed::profile(&changed, false).unwrap(), &r).unwrap();
    assert!(report
        .fields
        .iter()
        .any(|f| f.field == "tls.cipher_order" && f.status == Status::Mismatch));
    let measured = Registry::embedded()
        .get(ProfileId::new(
            Browser::Chrome,
            Version::new(157, 0, 8103, 38),
            Os::Macos,
            Channel::Stable,
        ))
        .unwrap();
    let mut expected = typed::profile(measured, true).unwrap();
    // The emitted claim includes authoritative, receipt-bound alternatives.
    // Changing only the representative core no longer changes that claim.
    expected.fields.insert(
        "http2.settings".into(),
        serde_json::json!({"deliberate_mutation": true}),
    );
    let mut r = Reference::from_json(include_bytes!("fixtures/chrome157-h2.json")).unwrap();
    r.provenance.os = "linux".into(); // Deliberately mismatched OS test context, not a new measurement claim.
    let report = verify(&expected, &r).unwrap();
    assert!(report
        .fields
        .iter()
        .any(|f| f.field == "http2.settings" && f.status == Status::Mismatch));
}
