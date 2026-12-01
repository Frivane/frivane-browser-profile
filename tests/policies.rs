#![cfg(feature = "capture")]
use frivane_browser_profile::verify::{verify, Expectation, FieldOrigin, Reference, Rule, Status};
use serde_json::json;
use std::collections::BTreeMap;
fn setup() -> (Expectation, Reference) {
    let r = Reference::from_json(include_bytes!("fixtures/chrome157-tcp.json")).unwrap();
    let e = Expectation {
        schema: 1,
        profile_id: "explicit-observed-snapshot".into(),
        fields: r.fields().unwrap(),
        rules: BTreeMap::new(),
        origins: BTreeMap::new(),
        notes: Vec::new(),
    };
    (e, r)
}
fn state(e: &Expectation, r: &Reference, name: &str) -> Status {
    verify(e, r)
        .unwrap()
        .fields
        .into_iter()
        .find(|f| f.field == name)
        .unwrap()
        .status
}
#[test]
fn extension_permutation_is_explicit_but_membership_duplicates_and_tail_are_strict() {
    let (mut e, r) = setup();
    let ids = e
        .fields
        .get_mut("tls.extensions")
        .unwrap()
        .as_array_mut()
        .unwrap();
    ids.reverse();
    assert_eq!(state(&e, &r, "tls.extensions"), Status::Mismatch);
    e.rules.insert(
        "tls.extensions".into(),
        Rule::PermutedExtensions {
            fixed_tail: Vec::new(),
        },
    );
    assert!(verify(&e, &r).unwrap().complete_match());
    e.rules.insert(
        "tls.extensions".into(),
        Rule::PermutedExtensions {
            fixed_tail: vec![41],
        },
    );
    assert_eq!(state(&e, &r, "tls.extensions"), Status::Mismatch);
    e.rules.insert(
        "tls.extensions".into(),
        Rule::PermutedExtensions {
            fixed_tail: Vec::new(),
        },
    );
    e.fields
        .get_mut("tls.extensions")
        .unwrap()
        .as_array_mut()
        .unwrap()
        .push(json!(10));
    assert_eq!(state(&e, &r, "tls.extensions"), Status::Mismatch);
}
#[test]
fn unknown_and_unmeasured_fields_keep_distinct_statuses() {
    let (mut e, r) = setup();
    e.fields.remove("tls.alpn");
    e.fields.insert("http3.settings".into(), json!([]));
    assert_eq!(state(&e, &r, "tls.alpn"), Status::MissingProfile);
    assert_eq!(state(&e, &r, "http3.settings"), Status::MissingReference);
    e.origins.insert(
        "http.headers.cookie".into(),
        FieldOrigin::Dynamic("current request".into()),
    );
    assert_eq!(state(&e, &r, "http.headers.cookie"), Status::MissingProfile);
    assert!(!verify(&e, &r).unwrap().complete_match());
}
#[test]
fn random_bytes_rule_checks_lengths_and_does_not_hide_missing_evidence() {
    let (mut e, r) = setup();
    e.fields.insert("tls.extension.ca34".into(), json!("0000"));
    e.rules.insert(
        "tls.extension.ca34".into(),
        Rule::RandomBytes { min: 2, max: 2 },
    );
    assert_eq!(state(&e, &r, "tls.extension.ca34"), Status::Mismatch);
    e.rules.insert("absent".into(), Rule::Exact);
    assert!(verify(&e, &r).is_err());
}

#[test]
fn finite_samples_reject_unobserved_values_and_never_explain_mismatches() {
    let (mut e, r) = setup();
    e.rules.insert(
        "tls.session_id_length".into(),
        Rule::ObservedSamples {
            values: vec![json!(32), json!(0)],
        },
    );
    e.fields.insert("tls.session_id_length".into(), json!(32));
    assert_eq!(state(&e, &r, "tls.session_id_length"), Status::Match);
    e.fields.insert("tls.session_id_length".into(), json!(31));
    let report = verify(&e, &r).unwrap();
    let f = report
        .fields
        .iter()
        .find(|f| f.field == "tls.session_id_length")
        .unwrap();
    assert_eq!(f.status, Status::Mismatch);
    assert!(f.explanation.is_none());
    let mut summary = frivane_browser_profile::verify::SurfaceSummary::default();
    summary.record("tcp", &report);
    assert_eq!(summary.unexplained, 1);
    assert_eq!(summary.counts["mismatch"], 1);
}

#[test]
fn explicit_gaps_are_explained_and_unknown_gaps_remain_unexplained() {
    let (mut e, r) = setup();
    e.fields.remove("tls.alpn");
    e.fields.remove("tls.cipher_order");
    e.origins.insert(
        "tls.alpn".into(),
        FieldOrigin::NotCaptured("no original ALPN measurement".into()),
    );
    let report = verify(&e, &r).unwrap();
    assert!(!report.complete_match());
    let mut summary = frivane_browser_profile::verify::SurfaceSummary::default();
    summary.record("tcp", &report);
    assert!(summary.remaining["tls.alpn"].reason.is_some());
    assert!(summary.remaining["tls.cipher_order"].reason.is_none());
    assert_eq!(summary.unexplained, 1);
    assert_eq!(summary.counts["missing_profile"], 2);
}
