use super::*;

pub(crate) fn allowed_on(os: ClientOs) -> OsAdmission {
    match os {
        ClientOs::Macos | ClientOs::Ios => OsAdmission::Pending,
        ClientOs::Windows | ClientOs::Linux | ClientOs::Android => OsAdmission::Refused,
    }
}

pub(crate) fn validate(p: &BrowserProfile) -> Result<(), ProfileError> {
    let id = &p.identity;
    require(id.brands.is_empty(), "Safari sends no sec-ch-ua brands")?;
    require(
        p.version.split('.').next() == Some(id.major.to_string().as_str()),
        "identity major must equal the browser major",
    )?;
    require(
        id.user_agents
            .iter()
            .all(|ua| allowed_on(ua.os) != OsAdmission::Refused),
        "UA for an OS the family refuses",
    )?;
    let version_token = format!("Version/{}.", id.major);
    require(
        id.user_agents
            .iter()
            .all(|ua| ua.value.contains(&version_token) && ua.value.contains(" Safari/")),
        "a Safari UA carries Version/<major>. and Safari/ (WKWebView strings do not)",
    )?;
    require(
        !id.user_agents.is_empty() || p.not_captured.iter().any(|f| f == "safari_user_agent"),
        "a missing Safari UA must be listed in not_captured",
    )
}
