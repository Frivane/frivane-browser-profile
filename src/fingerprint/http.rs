//! Stateless HTTP fingerprint encodings. Header values are never included in JA4H_b.
use sha2::{Digest, Sha256};

/// Ordered HTTP request headers (ordinary headers only, lowercase names).
/// Returns `None` for malformed input or pseudo-headers.
///
/// Follows the published JA4H diagram, independently implemented from its field
/// definitions. Cookie data contributes only hashed components. Do not use the
/// result as anonymization of low-entropy cookie values.
pub fn ja4h(method: &str, version: &str, headers: &[(String, String)]) -> Option<String> {
    if method.len() < 2 || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let version = match version {
        "1.0" => "10",
        "1.1" => "11",
        "2" => "20",
        "3" => "30",
        _ => return None,
    };
    if headers.len() > 512
        || headers.iter().any(|(n, v)| {
            n.is_empty()
                || !n.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
                })
                || v.contains(['\r', '\n'])
        })
    {
        return None;
    }
    let cookie = headers.iter().any(|(n, _)| n == "cookie");
    let referer = headers.iter().any(|(n, _)| n == "referer");
    let names: Vec<_> = headers
        .iter()
        .filter(|(n, _)| n != "cookie" && n != "referer")
        .map(|(n, _)| n.as_str())
        .collect();
    let mut language: String = headers
        .iter()
        .find(|(n, _)| n == "accept-language")
        .map(|(_, v)| {
            v.split([',', ';'])
                .next()
                .unwrap_or("")
                .chars()
                .filter(|c| c.is_ascii_alphabetic())
                .take(4)
                .collect::<String>()
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    while language.len() < 4 {
        language.push('0');
    }
    let mut cookies = Vec::new();
    for (_, v) in headers.iter().filter(|(n, _)| n == "cookie") {
        for pair in v.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            cookies.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    cookies.sort();
    let keys = cookies
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let pairs = cookies
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",");
    Some(format!(
        "{}{version}{}{}{:02}{language}_{}_{}_{}",
        method[..2].to_ascii_lowercase(),
        if cookie { 'c' } else { 'n' },
        if referer { 'r' } else { 'n' },
        names.len().min(99),
        hash12(&names.join(",")),
        hash12(&keys),
        hash12(&pairs)
    ))
}

/// Akamai HTTP/2 format: ordered SETTINGS | connection window increment |
/// PRIORITY frames | pseudo-header initials. Weights are the decoded 1..=256.
pub fn akamai(
    settings: &[(u16, u32)],
    window: u32,
    priorities: &[(u32, bool, u32, u16)],
    pseudo_headers: &[String],
) -> Option<String> {
    let names = pseudo_headers
        .iter()
        .map(|name| match name.as_str() {
            ":method" => Some("m"),
            ":authority" => Some("a"),
            ":scheme" => Some("s"),
            ":path" => Some("p"),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    if priorities.iter().any(|(_, _, _, w)| !(1..=256).contains(w)) {
        return None;
    }
    let settings = settings
        .iter()
        .map(|(id, v)| format!("{id}:{v}"))
        .collect::<Vec<_>>()
        .join(";");
    let priorities = if priorities.is_empty() {
        "0".to_owned()
    } else {
        priorities
            .iter()
            .map(|(s, e, d, w)| format!("{s}:{}:{d}:{w}", u8::from(*e)))
            .collect::<Vec<_>>()
            .join(",")
    };
    Some(format!(
        "{settings}|{window}|{priorities}|{}",
        names.join(",")
    ))
}

fn hash12(text: &str) -> String {
    if text.is_empty() {
        return "000000000000".to_owned();
    }
    Sha256::digest(text.as_bytes())
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect()
}
