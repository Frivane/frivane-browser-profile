//! Machine-readable coverage accounting; explained gaps never become matches.
use crate::verify::{FieldOrigin, FieldReport, Report, Status};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Per-profile and per-surface totals over a measured population.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SurfaceSummary {
    /// Exact profile identifier.
    pub profile: String,
    /// Captured surface (tcp, http2 or quic).
    pub surface: String,
    /// Number of references compared.
    pub samples: usize,
    /// Missing acquisition/reference scope for rows with zero samples.
    pub measurement_gap: Option<String>,
    /// References with complete coverage of all claims.
    pub complete: usize,
    /// All statuses, including both directions of missing coverage.
    pub counts: BTreeMap<String, usize>,
    /// Remaining fields and their explanations; absent explanation is explicit.
    pub remaining: BTreeMap<String, RemainingField>,
    /// Number of field occurrences without a recorded explanation.
    pub unexplained: usize,
}
impl Default for SurfaceSummary {
    fn default() -> Self {
        Self {
            profile: String::new(),
            surface: String::new(),
            samples: 0,
            complete: 0,
            measurement_gap: None,
            counts: ["match", "mismatch", "missing_profile", "missing_reference"]
                .map(|k| (k.into(), 0))
                .into_iter()
                .collect(),
            remaining: BTreeMap::new(),
            unexplained: 0,
        }
    }
}
/// One remaining discrepancy aggregated across references.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RemainingField {
    /// Occurrence counts by status.
    pub counts: BTreeMap<String, usize>,
    /// Explicit reason; None requires investigation.
    pub reason: Option<String>,
}
impl SurfaceSummary {
    /// Add a report without altering any comparison status or coverage claim.
    pub fn record(&mut self, surface: &str, report: &Report) {
        self.profile = report.profile_id.clone();
        self.surface = surface.into();
        self.samples += 1;
        self.complete += usize::from(report.complete_match());
        for field in &report.fields {
            let status = field.status.label();
            *self.counts.entry(status.into()).or_default() += 1;
            if field.status != Status::Match {
                let remaining = self.remaining.entry(field.field.clone()).or_default();
                *remaining.counts.entry(status.into()).or_default() += 1;
                // Any unexplained occurrence must keep the aggregate unexplained.
                if field.explanation.is_none() {
                    remaining.reason = None;
                    self.unexplained += 1;
                } else if remaining.counts.values().sum::<usize>() == 1 {
                    remaining.reason = field.explanation.clone();
                }
            }
        }
    }
}
impl Status {
    /// Stable machine-readable status identifier.
    pub fn label(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::Mismatch => "mismatch",
            Self::MissingProfile => "missing_profile",
            Self::MissingReference => "missing_reference",
        }
    }
}
/// Explain an explicit model gap without suppressing its missing status.
pub(crate) fn explanation(field: &FieldReport) -> Option<String> {
    match field.status {
        Status::Match | Status::Mismatch => None,
        Status::MissingReference => {
            Some("This reference did not capture the claimed field/surface".into())
        }
        Status::MissingProfile => match &field.profile_origin {
            Some(FieldOrigin::Dynamic(reason)) => {
                Some(format!("Outside fixed browser profile: {reason}"))
            }
            Some(FieldOrigin::NotCaptured(reason)) => Some(format!("Measurement gap: {reason}")),
            _ => None,
        },
    }
}
