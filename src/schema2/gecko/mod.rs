use super::family::*;
use super::schema::*;

mod h2;
mod identity;
mod quic;
mod tls;

pub(crate) fn fail(message: impl Into<String>) -> ProfileError {
    ProfileError(format!("firefox profile: {}", message.into()))
}

pub(crate) fn require(condition: bool, message: &str) -> Result<(), ProfileError> {
    if condition {
        Ok(())
    } else {
        Err(fail(message))
    }
}

pub(super) fn validate(p: &BrowserProfile) -> Result<(), ProfileError> {
        require(p.family == Family::Firefox, "family is not firefox")?;
        require(p.schema == 2, "Firefox profiles use schema 2")?;
        require(
            p.engine_version.is_none(),
            "Firefox has no separate engine version",
        )?;
        require(
            p.not_captured.iter().any(|item| item == "h3"),
            "h3 is not captured and must be listed",
        )?;
        tls::validate(&p.tls.hello, Transport::Tcp)?;
        tls::validate(&p.quic.hello, Transport::Quic)?;
        quic::validate(&p.quic.transport, &p.quic.initial)?;
        h2::validate(&p.http2)?;
        identity::validate(p)
    }
