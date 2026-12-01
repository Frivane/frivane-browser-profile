//! Finite TLS aliases retain source-bound observations, including optional padding.
use super::*;

pub(super) fn value(name: &str, value: &serde_json::Value) -> Result<(), ProfileError> {
    match name {
        "compression_methods" | "ec_point_formats" | "psk_modes" => {
            if decode::<Vec<u8>>(value)?.len() > 256 {
                return Err(invalid("oversized TLS vector"));
            }
        }
        "session_id_length" => {
            if decode::<u8>(value)? > 32 {
                return Err(invalid("invalid session ID length"));
            }
        }
        "extension.0015" => {
            let body = decode::<String>(value)?;
            if body.len() > 131070 || body.len() % 2 != 0 || !body.bytes().all(|b| b == b'0') {
                return Err(invalid("invalid measured TLS padding"));
            }
        }
        "extension.ca34" => {
            let body = decode::<String>(value)?;
            if body.len() > 131070
                || body.len() % 2 != 0
                || !body.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(invalid("invalid opaque extension sample"));
            }
        }
        "extensions" | "extension_order_with_grease" => {
            let ids = decode::<Vec<u16>>(value)?;
            if ids.len() > 256
                || ids.iter().enumerate().any(|(i, id)| {
                    if *id == 0x0a0a {
                        name == "extensions" || ids.iter().filter(|v| *v == id).count() > 2
                    } else {
                        ids[..i].contains(id)
                    }
                })
            {
                return Err(invalid("invalid measured TLS extension inventory"));
            }
        }
        "grease_extension_positions" => {
            let positions = decode::<Vec<u16>>(value)?;
            if positions.len() > 2
                || positions.iter().any(|n| *n >= 256)
                || positions.windows(2).any(|p| p[0] >= p[1])
            {
                return Err(invalid("invalid measured GREASE positions"));
            }
        }
        "ja4" => {
            let text = decode::<String>(value)?;
            let parts = text.split('_').collect::<Vec<_>>();
            if parts.len() != 3
                || parts[0].len() != 10
                || !parts[0].bytes().all(|b| b.is_ascii_alphanumeric())
                || parts[1..]
                    .iter()
                    .any(|p| p.len() != 12 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(invalid("invalid measured JA4 alias"));
            }
        }
        _ => return Err(invalid("unsupported measured TLS alias")),
    }
    Ok(())
}
