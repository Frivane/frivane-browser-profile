use super::family::*;
use super::schema::*;

mod h2;
mod identity;
mod quic;
mod tls;

pub(crate) fn fail(message: impl Into<String>) -> ProfileError {
    ProfileError(format!("safari profile: {}", message.into()))
}

pub(crate) fn require(condition: bool, message: &str) -> Result<(), ProfileError> {
    if condition {
        Ok(())
    } else {
        Err(fail(message))
    }
}

pub(super) fn validate(p: &BrowserProfile) -> Result<(), ProfileError> {
        require(p.family == Family::Safari, "family is not safari")?;
        require(p.schema == 2, "Safari profiles use schema 2")?;
        require(
            p.engine_version.is_none(),
            "Safari has no separate engine version",
        )?;
        require(
            p.not_captured.iter().any(|item| item == "h3"),
            "h3 is not captured and must be listed",
        )?;
        tls::validate(&p.tls.hello, Transport::Tcp)?;
        require(
            p.tls.carrier_alpn_h2 == ["h2"] && p.tls.carrier_alpn_http11 == ["http/1.1"],
            "carrier ALPN is h2 / http/1.1",
        )?;
        tls::validate(&p.quic.hello, Transport::Quic)?;
        quic::validate(&p.quic.transport, &p.quic.initial)?;
        h2::validate(&p.http2)?;
        identity::validate(p)
    }
