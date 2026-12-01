use crate::verify::{Expectation, Fields, Reference, Result, Rule};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

/// Outcome of one field comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Equal under the recorded policy.
    Match,
    /// Both present, but incompatible.
    Mismatch,
    /// The profile claims this field but no evidence contains it.
    MissingReference,
    /// The measurement contains this field but the profile does not model it.
    MissingProfile,
}
/// One auditable comparison with values and policy.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FieldReport {
    /// Stable dotted field name.
    pub field: String,
    /// Comparison outcome.
    pub status: Status,
    /// Expected value, if modelled.
    pub profile: Option<Value>,
    /// Measured value, if captured.
    pub reference: Option<Value>,
    /// Applied equality/normalization rule.
    pub rule: Rule,
    /// Measurement status of the claim in the profile's own source data.
    pub profile_origin: Option<crate::verify::FieldOrigin>,
    /// Reason for a remaining gap; None on an incompatible or unclassified field.
    pub explanation: Option<String>,
}
/// Deterministic JSON/text report. Partial coverage is never labelled complete.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    /// Report schema version.
    pub schema: u32,
    /// Selected profile identifier.
    pub profile_id: String,
    /// Acquisition metadata retained with the result.
    pub provenance: crate::verify::Provenance,
    /// Per-field evidence, sorted by name.
    pub fields: Vec<FieldReport>,
    /// Profile-level measurement gaps, never normalization exceptions.
    pub profile_notes: Vec<String>,
}
impl Report {
    /// At least one field is incompatible (independent of coverage).
    pub fn has_mismatch(&self) -> bool {
        self.fields.iter().any(|f| f.status == Status::Mismatch)
    }
    /// Every field has evidence on both sides and matches.
    pub fn complete_match(&self) -> bool {
        !self.fields.is_empty() && self.fields.iter().all(|f| f.status == Status::Match)
    }
    /// CI exit code: 1 for mismatch, 3 for incomplete strict comparison, 0 otherwise.
    pub fn exit_code(&self, strict: bool) -> u8 {
        if self.has_mismatch() {
            1
        } else if strict && !self.complete_match() {
            3
        } else {
            0
        }
    }
    /// Human-readable report; does not print wire/header values.
    pub fn text(&self) -> String {
        let mut out = format!(
            "Profile: {}\nReference: {} {} / {} / {}\n",
            self.profile_id,
            self.provenance.browser,
            self.provenance.version,
            self.provenance.os,
            self.provenance.captured_on
        );
        for note in &self.profile_notes {
            out.push_str(&format!("Profile note: {note}\n"));
        }
        for f in &self.fields {
            let status = match f.status {
                Status::Match => "match",
                Status::Mismatch => "MISMATCH",
                Status::MissingReference => "missing reference",
                Status::MissingProfile => "missing profile",
            };
            out.push_str(&format!("{status:18} {}\n", f.field));
            if let Some(reason) = &f.explanation {
                out.push_str(&format!("  Reason: {reason}\n"));
            }
        }
        out.push_str(if self.complete_match() {
            "Complete match\n"
        } else if self.has_mismatch() {
            "FAIL: incompatible fields\n"
        } else {
            "Partial match: evidence/model coverage incomplete\n"
        });
        out
    }
}
/// Compare profile claims with independently parsed evidence.
pub fn verify(profile: &Expectation, reference: &Reference) -> Result<Report> {
    if profile.schema != 1 || profile.fields.is_empty() || profile.profile_id.trim().is_empty() {
        return Err("invalid/empty expectation".into());
    }
    if profile
        .rules
        .keys()
        .any(|key| !profile.fields.contains_key(key))
    {
        return Err("rule without expected field".into());
    }
    let observed = reference.fields()?;
    let fields = compare(&profile.fields, &observed, &profile.rules, &profile.origins);
    Ok(Report {
        schema: 1,
        profile_id: profile.profile_id.clone(),
        provenance: reference.provenance.clone(),
        fields,
        profile_notes: profile.notes.clone(),
    })
}
fn compare(
    a: &Fields,
    b: &Fields,
    rules: &std::collections::BTreeMap<String, Rule>,
    origins: &std::collections::BTreeMap<String, crate::verify::FieldOrigin>,
) -> Vec<FieldReport> {
    a.keys()
        .chain(b.keys())
        .chain(origins.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|key| {
            let profile = a.get(key).cloned();
            let reference = b.get(key).cloned();
            let rule = rules.get(key).cloned().unwrap_or_default();
            let status = match (&profile, &reference) {
                (Some(p), Some(r)) => {
                    if equal(p, r, &rule) {
                        Status::Match
                    } else {
                        Status::Mismatch
                    }
                }
                (Some(_), None) => Status::MissingReference,
                (None, Some(_)) => Status::MissingProfile,
                (None, None) => Status::MissingProfile,
            };
            let mut report = FieldReport {
                field: key.clone(),
                status,
                profile,
                reference,
                rule,
                profile_origin: origins.get(key).cloned(),
                explanation: None,
            };
            report.explanation = crate::verify::summary::explanation(&report);
            report
        })
        .collect()
}
fn ids(v: &Value) -> Option<Vec<u64>> {
    v.as_array()?.iter().map(Value::as_u64).collect()
}
fn unique(v: &[u64]) -> bool {
    v.iter().collect::<BTreeSet<_>>().len() == v.len()
}
fn equal(a: &Value, b: &Value, rule: &Rule) -> bool {
    match rule {
        Rule::Exact => a == b,
        Rule::ObservedSamples { values } => {
            !values.is_empty() && values.len() <= 256 && values.contains(a) && values.contains(b)
        }
        Rule::RandomBytes { min, max } => {
            let valid = |v: &Value| {
                v.as_str()
                    .and_then(|s| hex::decode(s).ok())
                    .is_some_and(|bytes| (*min..=*max).contains(&bytes.len()))
            };
            *min <= *max && valid(a) && valid(b)
        }
        Rule::UnorderedIds | Rule::PermutedExtensions { .. } => {
            let (Some(mut x), Some(mut y)) = (ids(a), ids(b)) else {
                return false;
            };
            if !unique(&x) || !unique(&y) {
                return false;
            }
            if let Rule::PermutedExtensions { fixed_tail } = rule {
                let tail: Vec<_> = fixed_tail.iter().map(|id| *id as u64).collect();
                if !x.ends_with(&tail) || !y.ends_with(&tail) {
                    return false;
                }
                if [x.as_slice(), y.as_slice()]
                    .iter()
                    .any(|v| v.contains(&41) && v.last() != Some(&41))
                {
                    return false;
                }
            }
            x.sort_unstable();
            y.sort_unstable();
            x == y
        }
    }
}
