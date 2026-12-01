//! Bounds and source binding for the finite reconciliation inventory.
use super::{check::invalid, *};
use serde::de::DeserializeOwned;
mod http;
mod tls;

pub(super) fn validate(m: &Measurements, id: &ProfileId) -> Result<(), ProfileError> {
    if m.field_samples.len() > 256 {
        return Err(invalid("too many reconciliation fields"));
    }
    for (i, field) in m.field_samples.iter().enumerate() {
        if m.field_samples[..i].iter().any(|f| f.field == field.field)
            || field.samples.is_empty()
            || field.samples.len() > 256
        {
            return Err(invalid("duplicate or unbounded reconciliation samples"));
        }
        let surface = if field.field.starts_with("quic.") {
            "quic"
        } else if field.field.starts_with("tls.") {
            "tcp"
        } else {
            "http2"
        };
        for (j, sample) in field.samples.iter().enumerate() {
            if sample.sources.is_empty()
                || sample.sources.len() > 256
                || field.samples[..j].iter().any(|s| s.value == sample.value)
                || serde_json::to_vec(&sample.value)
                    .map_err(|_| invalid("sample encoding"))?
                    .len()
                    > 128 * 1024
            {
                return Err(invalid("invalid or unsourced reconciliation sample"));
            }
            value(&field.field, &sample.value, id)?;
            for source in &sample.sources {
                if !m.artifacts.contains(source) || !source.surfaces.iter().any(|s| s == surface) {
                    return Err(invalid(
                        "reconciliation source is not a hashed surface artifact",
                    ));
                }
            }
        }
    }
    Ok(())
}
fn decode<T: DeserializeOwned>(value: &serde_json::Value) -> Result<T, ProfileError> {
    serde_json::from_value(value.clone()).map_err(|_| invalid("invalid reconciliation value type"))
}
fn value(field: &str, value: &serde_json::Value, id: &ProfileId) -> Result<(), ProfileError> {
    if let Some(name) = field
        .strip_prefix("tls.")
        .or_else(|| field.strip_prefix("quic.tls."))
    {
        return tls::value(name, value);
    }
    match field {
        _ if field == "http2.priorities" => {
            let entries = decode::<Vec<(u32, bool, u32, u16)>>(value)?;
            if entries.len() > 256
                || entries.iter().any(|(stream, _, dependency, weight)| {
                    *stream == 0
                        || *stream >= 1 << 31
                        || *dependency >= 1 << 31
                        || !(1..=256).contains(weight)
                })
            {
                return Err(invalid("invalid PRIORITY sample"));
            }
        }
        _ if field == "quic.initial.first_flight" => {
            super::measurement_check::flight(&decode::<Vec<InitialPacket>>(value)?)?;
        }
        _ if field == "http2.settings" => settings_value(value)?,
        _ if field == "http2.akamai" => {
            let text = decode::<String>(value)?;
            if text.is_empty() || text.len() > 16384 || !text.is_ascii() {
                return Err(invalid("invalid measured Akamai alias"));
            }
        }
        _ if field == "quic.transport.ff73db" => {
            let text = decode::<String>(value)?;
            if text.len() > 2048
                || text.len() % 2 != 0
                || !text.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(invalid("invalid legacy version-information sample"));
            }
        }
        _ if field.starts_with("http2.requests.") => request_value(field, value, id)?,
        _ if field.starts_with("http.")
            || [
                "http2.headers_priority",
                "http2.first_stream_id",
                "http2.window_update",
            ]
            .contains(&field) =>
        {
            http::value(field, value, id)?
        }
        _ => return Err(invalid("unsupported reconciliation field")),
    }
    Ok(())
}

fn request_value(
    field: &str,
    value: &serde_json::Value,
    id: &ProfileId,
) -> Result<(), ProfileError> {
    let rest = field
        .strip_prefix("http2.requests.")
        .ok_or_else(|| invalid("request prefix"))?;
    let (stream, name) = rest
        .split_once('.')
        .ok_or_else(|| invalid("request field"))?;
    let stream: u32 = stream.parse().map_err(|_| invalid("request stream"))?;
    if stream == 0 || stream >= 1 << 31 || stream.is_multiple_of(2) {
        return Err(invalid("invalid request stream"));
    }
    match name {
        "priority" => {
            if decode::<Option<(bool, u32, u8)>>(value)?
                .is_some_and(|(_, dependency, _)| dependency >= 1 << 31)
            {
                return Err(invalid("invalid request priority"));
            }
        }
        "window_increment" => {
            if decode::<Option<u32>>(value)?.is_some_and(|n| n > 0x7fff_ffff) {
                return Err(invalid("invalid request window"));
            }
        }
        "pseudo_order" => {
            let names = decode::<Vec<String>>(value)?;
            let mut unique = names.clone();
            unique.sort();
            unique.dedup();
            if names.len() != 4
                || unique.len() != 4
                || names
                    .iter()
                    .any(|n| ![":method", ":scheme", ":authority", ":path"].contains(&n.as_str()))
            {
                return Err(invalid("invalid request pseudo-header inventory"));
            }
        }
        "header_order" => {
            let names = decode::<Vec<String>>(value)?;
            if names.len() > 256 || names.iter().any(|n| !super::check::header_name(n)) {
                return Err(invalid("invalid request header inventory"));
            }
        }
        _ => {
            let name = name
                .strip_prefix("headers.")
                .ok_or_else(|| invalid("request inventory field"))?;
            http::value(&format!("http.headers.{name}"), value, id)?;
        }
    }
    Ok(())
}

fn settings_value(value: &serde_json::Value) -> Result<(), ProfileError> {
    let settings = decode::<Vec<(u16, u32)>>(value)?;
    if settings.is_empty() || settings.len() > 256 {
        return Err(invalid("invalid SETTINGS inventory"));
    }
    for (i, (key, val)) in settings.iter().enumerate() {
        if settings[..i].iter().any(|s| s.0 == *key)
            || (matches!(key, 2 | 8 | 9) && *val > 1)
            || (*key == 4 && *val > 0x7fff_ffff)
            || (*key == 5 && !(16384..=16777215).contains(val))
        {
            return Err(invalid("invalid SETTINGS inventory value"));
        }
    }
    Ok(())
}
