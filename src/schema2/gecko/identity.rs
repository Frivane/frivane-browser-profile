use super::*;

pub(crate) fn allowed_on(os: ClientOs) -> OsAdmission {
    match os {
        ClientOs::Macos | ClientOs::Windows | ClientOs::Linux => OsAdmission::Pending,
        ClientOs::Android | ClientOs::Ios => OsAdmission::Refused,
    }
}

pub(crate) fn validate(p: &BrowserProfile) -> Result<(), ProfileError> {
    let id = &p.identity;
    require(id.brands.is_empty(), "Firefox sends no sec-ch-ua brands")?;
    require(!id.user_agents.is_empty(), "at least one measured UA")?;
    let token = format!("rv:{}.0) Gecko/20100101 Firefox/{}.0", id.major, id.major);
    require(
        id.user_agents.iter().all(|ua| ua.value.ends_with(&token)),
        "UA must carry the profile major as rv and Firefox version",
    )?;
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
    require(
        id.user_agents.iter().any(|ua| ua.form == UaForm::Headed)
            || p.not_captured
                .iter()
                .any(|item| item == "headed_user_agent"),
        "a headless-only UA needs headed_user_agent in not_captured",
    )?;
    require(
        id.accept_language.is_some() && id.accept_encoding.is_some(),
        "Accept-Language and Accept-Encoding are measured",
    )?;
    require(
        p.engine_version_source.is_none(),
        "Firefox has no separate engine version",
    )
}
