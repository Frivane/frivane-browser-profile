//! Only the exact Chrome 157 build has a release baseline.
//! Mode and OS remain properties of the individual observations.
use super::*;

static SOURCES: &[(&str, &str, &str, &str)] = &[
    (
        include_str!("../../data/chrome-157.0.8103.38-linux-stable.json"),
        include_str!("../../data/chrome-157.0.8103.38-linux-stable-measurement.json"),
        include_str!("../../data/chrome-157.0.8103.38-linux-stable-requests.json"),
        include_str!("../../data/chrome-157.0.8103.38-linux-stable-fields.json"),
    ),
    (
        include_str!("../../data/chrome-157.0.8103.38-macos-stable.json"),
        include_str!("../../data/chrome-157.0.8103.38-macos-stable-measurement.json"),
        include_str!("../../data/chrome-157.0.8103.38-macos-stable-requests.json"),
        include_str!("../../data/chrome-157.0.8103.38-macos-stable-fields.json"),
    ),
];

pub(super) fn profiles() -> Vec<Profile> {
    SOURCES
        .iter()
        .map(|&(core, evidence, requests, fields)| load(core, evidence, requests, fields))
        .collect()
}

fn load(core: &str, evidence: &str, requests: &str, fields: &str) -> Profile {
    let mut data: ProfileData = serde_json::from_str(core).expect("embedded core JSON");
    let mut measurement: Measurements =
        serde_json::from_str(evidence).expect("embedded evidence JSON");
    measurement.requests = serde_json::from_str(requests).expect("embedded requests JSON");
    measurement.field_samples = serde_json::from_str(fields).expect("embedded field samples JSON");
    data.measurements = Some(measurement);
    Profile::new(data).expect("validated embedded measurements")
}
