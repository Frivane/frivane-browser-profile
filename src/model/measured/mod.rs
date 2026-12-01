//! Embedded observations, organized by browser family. No runtime file access.
use super::*;

mod chrome;
mod edge;
mod firefox;
mod opera;
mod safari;

pub(super) fn profiles() -> Vec<Profile> {
    let mut entries = Vec::new();
    entries.extend(chrome::profiles());
    entries.extend(firefox::profiles());
    entries.extend(safari::profiles());
    entries.extend(edge::profiles());
    entries.extend(opera::profiles());
    entries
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
