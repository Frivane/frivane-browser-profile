use super::*;

pub(super) fn value(
    field: &str,
    value: &serde_json::Value,
    id: &ProfileId,
) -> Result<(), ProfileError> {
    match field {
        "http.header_order" => names(value, false),
        "http.pseudo_order" => names(value, true),
        "http.ja4h_b" => {
            let text = decode::<String>(value)?;
            if text.len() != 12 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid("invalid measured header hash"));
            }
            Ok(())
        }
        "http.client_hints" => {
            let hints = decode::<Vec<(String, String)>>(value)?;
            if hints.len() > 256 {
                return Err(invalid("too many client hints"));
            }
            for (name, value) in hints {
                hint(&name, &value, id)?;
            }
            Ok(())
        }
        "http2.headers_priority" => {
            if decode::<Option<(bool, u32, u8)>>(value)?.is_some_and(|(_, n, _)| n >= 1 << 31) {
                return Err(invalid("invalid measured priority"));
            }
            Ok(())
        }
        "http2.first_stream_id" => {
            let n = decode::<u32>(value)?;
            if n == 0 || n % 2 == 0 || n >= 1 << 31 {
                return Err(invalid("invalid first stream"));
            }
            Ok(())
        }
        "http2.window_update" => {
            if decode::<u32>(value)? > 0x7fff_ffff {
                return Err(invalid("invalid measured window update"));
            }
            Ok(())
        }
        _ if field.starts_with("http.headers.") => {
            let name = field.strip_prefix("http.headers.").unwrap();
            let values = decode::<Vec<String>>(value)?;
            if values.len() > 256 {
                return Err(invalid("too many header values"));
            }
            for value in values {
                header(name, &value, id)?;
            }
            Ok(())
        }
        _ if field.starts_with("http.client_hints.") => hint(
            field.strip_prefix("http.client_hints.").unwrap(),
            &decode::<String>(value)?,
            id,
        ),
        _ => Err(invalid("unsupported measured HTTP alias")),
    }
}

fn names(value: &serde_json::Value, pseudo: bool) -> Result<(), ProfileError> {
    let names = decode::<Vec<String>>(value)?;
    if names.len() > 256
        || names.iter().any(|n| {
            if pseudo {
                ![":method", ":scheme", ":authority", ":path"].contains(&n.as_str())
            } else {
                !super::super::check::header_name(n)
            }
        })
    {
        return Err(invalid("invalid measured header order"));
    }
    let mut unique = names.clone();
    unique.sort();
    unique.dedup();
    if pseudo && (![0, 4].contains(&names.len()) || unique.len() != names.len()) {
        return Err(invalid(
            "incomplete or repeated measured pseudo-header order",
        ));
    }
    Ok(())
}

fn header(name: &str, value: &str, id: &ProfileId) -> Result<(), ProfileError> {
    if !super::super::check::header_name(name)
        || [
            "origin",
            "referer",
            "host",
            "alt-used",
            "cookie",
            "authorization",
            "proxy-authorization",
        ]
        .contains(&name)
        || value.len() > 16384
        || value.contains(['\r', '\n', '\0'])
    {
        return Err(invalid("invalid, endpoint or credential header value"));
    }
    super::super::check::identity_value(name, value, id)
}

fn hint(name: &str, value: &str, id: &ProfileId) -> Result<(), ProfileError> {
    if !name.starts_with("sec-ch-") {
        return Err(invalid("invalid measured client hint"));
    }
    header(name, value, id)
}
