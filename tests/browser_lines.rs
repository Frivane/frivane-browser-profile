#![cfg(feature = "verify")]
use frivane_browser_profile::verify::{adapter::typed, verify, Reference, Status};
use frivane_browser_profile::{Browser, Channel, Os, ProfileId, Registry};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
#[test]
fn all_measured_line_samples_report_every_field_and_each_claim_mutation() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lines");
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(dir.join("MANIFEST.json")).unwrap()).unwrap();
    let report_dir = Some(
        std::env::var_os("PROFILE_VERIFY_REPORT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/verification")
            }),
    );
    if let Some(out) = &report_dir {
        std::fs::create_dir_all(out).unwrap();
    }
    let mut summary = Vec::new();
    let mut compared_fields = std::collections::BTreeSet::new();
    let mut groups =
        std::collections::BTreeMap::<String, frivane_browser_profile::verify::SurfaceSummary>::new(
        );
    let mut samples = manifest["samples"].as_array().unwrap().clone();
    for (file, surface, os) in [
        ("chrome157-tcp.json", "tcp", "linux"),
        ("chrome157-h2.json", "http2", "macos"),
        ("chrome157-quic.json", "quic", "macos"),
    ] {
        let bytes = std::fs::read(dir.parent().unwrap().join(file)).unwrap();
        samples.push(serde_json::json!({"file":format!("../{file}"),"browser":"chrome","version":"157.0.8103.38","os":os,"channel":"stable","surface":surface,"sha256":hex::encode(Sha256::digest(bytes))}));
    }
    let declared_sources = samples
        .iter()
        .map(|sample| (sample["file"].as_str().unwrap().to_owned(), sample))
        .collect::<std::collections::BTreeMap<_, _>>();
    for sample in &samples {
        let file = sample["file"].as_str().unwrap();
        let bytes = std::fs::read(dir.join(file)).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            sample["sha256"].as_str().unwrap()
        );
        let r = Reference::from_json(&bytes).unwrap_or_else(|err| panic!("{file}: {err}"));
        let b = match sample["browser"].as_str().unwrap() {
            "chrome" => Browser::Chrome,
            "firefox" => Browser::Firefox,
            "safari" => Browser::Safari,
            "edge" => Browser::Edge,
            "opera" => Browser::Opera,
            _ => panic!("unknown measured family"),
        };
        let channel = if sample["channel"] == "esr" {
            Channel::Esr
        } else {
            Channel::Stable
        };
        let version = sample["version"].as_str().unwrap().parse().unwrap();
        let p = Registry::embedded()
            .get(ProfileId::new(
                b,
                version,
                match sample["os"].as_str().unwrap_or(r.provenance.os.as_str()) {
                    "linux" => Os::Linux,
                    "macos" => Os::Macos,
                    "ios" => Os::Ios,
                    _ => panic!("unknown measured OS"),
                },
                channel,
            ))
            .unwrap();
        let fields = r.fields().unwrap();
        let sni = fields
            .get("tls.sni_present")
            .or_else(|| fields.get("quic.tls.sni_present"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let e = typed::profile(p, sni).unwrap();
        let report = verify(&e, &r).unwrap();
        let surface = sample["surface"].as_str().unwrap();
        groups
            .entry(format!("{}:{surface}", report.profile_id))
            .or_default()
            .record(surface, &report);
        let mut counts = std::collections::BTreeMap::from([
            ("match".to_owned(), 0usize),
            ("mismatch".to_owned(), 0),
            ("missing_profile".to_owned(), 0),
            ("missing_reference".to_owned(), 0),
        ]);
        for field in &report.fields {
            let status = serde_json::to_value(field.status)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned();
            *counts.entry(status).or_insert(0usize) += 1;
        }
        // Retain all differences for diagnosis; the aggregate assertion below requires zero.
        // Independently change every comparable claim to verify mismatch detection.
        let mut mutations = 0;
        for f in report
            .fields
            .iter()
            .filter(|f| matches!(f.status, Status::Match | Status::Mismatch))
        {
            compared_fields.insert((report.profile_id.clone(), f.field.clone()));
            let mut changed = e.clone();
            changed.fields.insert(
                f.field.clone(),
                serde_json::json!({"deliberate_mutation":true}),
            );
            let m = verify(&changed, &r).unwrap();
            assert!(
                m.fields
                    .iter()
                    .any(|changed| changed.field == f.field && changed.status == Status::Mismatch),
                "{file}: mutation {} escaped",
                f.field
            );
            mutations += 1;
        }
        assert!(mutations >= 3, "{file}: no comparable claims");
        summary.push(serde_json::json!({"sample":file,"surface":sample["surface"],"profile":report.profile_id,"counts":counts,"complete":report.complete_match(),"claim_mutations_rejected":mutations,"mismatches":report.fields.iter().filter(|f|f.status==Status::Mismatch).map(|f|&f.field).collect::<Vec<_>>() }));
        if let Some(out) = &report_dir {
            std::fs::write(
                out.join(file.trim_start_matches("../")),
                serde_json::to_vec_pretty(&report).unwrap(),
            )
            .unwrap();
            std::fs::write(
                out.join(file.trim_start_matches("../").replace(".json", ".txt")),
                report.text(),
            )
            .unwrap();
        }
    }
    assert_eq!(
        summary.len(),
        manifest["samples"].as_array().unwrap().len() + 3
    );
    let mut decoded_sources = std::collections::BTreeMap::new();
    // Include measured profiles with no reference for a surface, without manufacturing evidence.
    for id in Registry::embedded().ids() {
        let profile = Registry::embedded().get(id).unwrap();
        let identity = serde_json::to_value(id).unwrap();
        for field in &profile.measurements().unwrap().field_samples {
            assert!(
                compared_fields.contains(&(id.to_string(), field.field.clone())),
                "unexercised corrected field: {id} {}",
                field.field
            );
            for measured in &field.samples {
                for source in &measured.sources {
                    let relative = source.file.strip_prefix("verification/fixtures/").unwrap();
                    let name = relative
                        .strip_prefix("lines/")
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("../{relative}"));
                    let declared = declared_sources
                        .get(&name)
                        .expect("finite source absent from manifest");
                    for key in ["browser", "version", "channel"] {
                        assert_eq!(
                            declared[key], identity[key],
                            "cross-identity source: {id} {name}"
                        );
                    }
                    if let Some(os) = declared.get("os").and_then(Value::as_str) {
                        assert_eq!(os, identity["os"].as_str().unwrap(), "source OS: {name}");
                    }
                    let bytes = std::fs::read(dir.parent().unwrap().join(relative)).unwrap();
                    assert_eq!(
                        hex::encode(Sha256::digest(&bytes)),
                        source.sha256,
                        "source changed: {relative}"
                    );
                    // Every use still rechecks the byte hash. Decode identical content once.
                    let actual = decoded_sources
                        .entry(source.sha256.clone())
                        .or_insert_with(|| Reference::from_json(&bytes).unwrap().fields().unwrap());
                    assert_eq!(
                        actual.get(&field.field),
                        Some(&measured.value),
                        "unsourced alternative: {id} {} from {relative}",
                        field.field
                    );
                }
            }
        }
        for surface in ["tcp", "http2", "quic", "http3"] {
            groups.entry(format!("{id}:{surface}")).or_insert_with(|| {
                frivane_browser_profile::verify::SurfaceSummary {
                    profile: id.to_string(),
                    surface: surface.into(),
                    measurement_gap: Some(
                        if surface == "http3"
                            || (surface == "http2"
                                && Registry::embedded().get(id).unwrap().http2().is_none())
                            || (surface == "quic"
                                && Registry::embedded().get(id).unwrap().quic().is_none())
                        {
                            "No measurement for this exact browser/version/OS/channel"
                        } else {
                            "No reference supplied for this surface in this fixture suite"
                        }
                        .into(),
                    ),
                    ..Default::default()
                }
            });
        }
    }
    let summary = serde_json::json!({"schema":1,"sample_count":summary.len(),"unexplained":groups.values().map(|s|s.unexplained).sum::<usize>(),"profiles":groups.values().collect::<Vec<_>>(),"samples":summary});
    if let Some(out) = &report_dir {
        std::fs::write(
            out.join("SUMMARY.json"),
            serde_json::to_vec_pretty(&summary).unwrap(),
        )
        .unwrap();
    }
    assert_eq!(
        summary["unexplained"].as_u64().unwrap(),
        0,
        "unexplained wire differences; see SUMMARY.json"
    );
}
