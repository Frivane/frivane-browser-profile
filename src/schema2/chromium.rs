//! Shared constraints for Chrome, Edge and Opera documents.
use super::family::{Family, ProfileError};
use super::schema::BrowserProfile;

pub(super) fn validate(p: &BrowserProfile) -> Result<(), ProfileError> {
    if p.version.split('.').next() != Some(p.identity.major.to_string().as_str()) {
        return Err(ProfileError(
            "identity major differs from browser version".into(),
        ));
    }
    if matches!(p.family, Family::Edge | Family::Opera) {
        if p.engine_version.is_none() && !p.is_not_captured("chromium_full_version") {
            return Err(ProfileError(
                "missing Chromium version must be explicit".into(),
            ));
        }
        if !p.is_not_captured("h3") {
            return Err(ProfileError("missing h3 capture must be explicit".into()));
        }
    }
    if let Some(reason) = super::limits::stock_violations(p).first() {
        return Err(ProfileError(format!(
            "unsupported stack capability: {reason}"
        )));
    }
    Ok(())
}
