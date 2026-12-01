use super::*;

pub(super) fn invalid(message: &str) -> ProfileError {
    ProfileError::Invalid(message.to_owned())
}

pub(super) fn validate(data: &ProfileData) -> Result<(), ProfileError> {
    let p = &data.provenance;
    if !matches!(data.schema, 1 | 2) {
        return Err(invalid("unsupported typed schema"));
    }
    if data.id.browser != p.browser || data.id.os != p.os || data.id.version != p.version {
        return Err(invalid(
            "provenance browser/version/OS differs from profile identity",
        ));
    }
    if matches!(p.browser, Browser::Chrome | Browser::Edge | Browser::Opera)
        && p.version.components().len() != 4
    {
        return Err(invalid(
            "Chromium browser identity requires four version components",
        ));
    }
    text(&p.source)?;
    date(&p.measured_on)?;
    if let Some(id) = &data.source_content_id {
        text(id)?;
    }
    for gap in &data.not_captured {
        text(gap)?;
    }
    super::measurement_check::validate(data)?;
    hello(&data.tls)?;
    let has_h2 = data.tls.alpn.iter().any(|p| p == "h2");
    if (data.schema == 1 && has_h2 != data.http2.is_some()) || (!has_h2 && data.http2.is_some()) {
        return Err(invalid(
            "TCP ALPN h2 and HTTP/2 settings must be present together",
        ));
    }
    let tcp_h3 = data.tls.alpn.iter().any(|p| h3(p));
    if tcp_h3 && data.quic.is_none() {
        return Err(invalid("ALPN h3 requires QUIC data"));
    }
    if tcp_h3 {
        return Err(invalid("h3 is not a TCP application protocol"));
    }
    if let Some(http2) = &data.http2 {
        validate_h2(http2)?;
    }
    if let Some(quic) = &data.quic {
        validate_quic(quic)?;
    }
    if data.headers.len() > 256 {
        return Err(invalid("too many headers"));
    }
    for (index, header) in data.headers.iter().enumerate() {
        if !header_name(&header.name) || data.headers[..index].iter().any(|h| h.name == header.name)
        {
            return Err(invalid(
                "ordinary header names must be unique lowercase tokens",
            ));
        }
        captured(&header.value)?;
        if let Captured::Observed(value) | Captured::SourceDerived(value) = &header.value {
            if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) || value.len() > 16_384 {
                return Err(invalid("invalid header value"));
            }
        }
    }
    identity_headers(data)?;
    Ok(())
}

pub(super) fn date(value: &str) -> Result<(), ProfileError> {
    let b = value.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || b.iter()
            .enumerate()
            .any(|(i, c)| i != 4 && i != 7 && !c.is_ascii_digit())
    {
        return Err(invalid("measurement date must be YYYY-MM-DD"));
    }
    let year: u32 = value[..4].parse().map_err(|_| invalid("invalid year"))?;
    let month: usize = value[5..7].parse().map_err(|_| invalid("invalid month"))?;
    let day: u32 = value[8..].parse().map_err(|_| invalid("invalid day"))?;
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if year == 0 || !(1..=12).contains(&month) || day == 0 || day > days[month - 1] {
        return Err(invalid("measurement date is not a calendar date"));
    }
    Ok(())
}

pub(super) fn text(value: &str) -> Result<(), ProfileError> {
    if value.trim().is_empty() || value.len() > 4096 || value.chars().any(char::is_control) {
        return Err(invalid(
            "source/reason must be nonempty bounded text without control characters",
        ));
    }
    Ok(())
}

pub(super) fn captured<T>(value: &Captured<T>) -> Result<(), ProfileError> {
    match value {
        Captured::Dynamic(reason) | Captured::NotCaptured(reason) => text(reason),
        _ => Ok(()),
    }
}

fn order(value: &Order) -> Result<(), ProfileError> {
    if let Order::NotCaptured(reason) = value {
        text(reason)?;
    }
    Ok(())
}

fn grease(id: u16) -> bool {
    id & 0x0f0f == 0x0a0a && id >> 8 == id & 0xff
}

fn codes(values: &[u16], label: &str) -> Result<(), ProfileError> {
    if values.is_empty() || values.len() > 256 || values.iter().any(|v| grease(*v)) {
        return Err(invalid(label));
    }
    Ok(())
}

fn unique<T: Eq + Copy>(values: impl Iterator<Item = T>) -> bool {
    let mut seen = Vec::new();
    for value in values {
        if seen.contains(&value) {
            return false;
        }
        seen.push(value);
    }
    true
}

fn hello(tls: &ClientHello) -> Result<(), ProfileError> {
    codes(
        &tls.cipher_suites,
        "invalid cipher suites or embedded GREASE",
    )?;
    codes(
        &tls.supported_versions,
        "invalid TLS versions or embedded GREASE",
    )?;
    codes(&tls.groups, "invalid groups or embedded GREASE")?;
    codes(
        &tls.signature_algorithms,
        "invalid signatures or embedded GREASE",
    )?;
    if !unique(tls.cipher_suites.iter().copied())
        || !unique(tls.groups.iter().copied())
        || !unique(tls.supported_versions.iter().copied())
        || !unique(tls.key_shares.iter().copied())
    {
        return Err(invalid("duplicate cipher/version/group/key share"));
    }
    // Signature duplicates are allowed: some measured WebKit offers contain them.
    if tls.key_shares.len() > 256 || tls.key_shares.iter().any(|g| !tls.groups.contains(g)) {
        return Err(invalid("key share must be an offered non-GREASE group"));
    }
    if tls.certificate_compression.len() > 127
        || !unique(tls.certificate_compression.iter().copied())
    {
        return Err(invalid("invalid certificate compression list"));
    }
    if !matches!(tls.grease.extensions, 0 | 2) {
        return Err(invalid("GREASE extension count must be zero or two"));
    }
    if tls.alpn.is_empty()
        || tls.alpn.len() > 32
        || tls.alpn.iter().any(|p| p.is_empty() || p.len() > 255)
        || !unique(tls.alpn.iter().map(String::as_str))
    {
        return Err(invalid("invalid ALPN names"));
    }
    if tls.supported_versions.len() > 127 {
        return Err(invalid("TLS version list exceeds its u8 wire length"));
    }
    order(&tls.extension_order)?;
    if let Order::PermutedWithFixedTail(tail) = &tls.extension_order {
        if tail.is_empty()
            || !unique(tail.iter().copied())
            || tail
                .iter()
                .any(|id| !tls.extensions.iter().any(|e| e.id == *id))
        {
            return Err(invalid("invalid fixed extension tail"));
        }
    }
    extensions(tls)?;
    extension_values(tls)
}

fn extensions(tls: &ClientHello) -> Result<(), ProfileError> {
    if tls.extensions.len() > 256 || !unique(tls.extensions.iter().map(|e| e.id)) {
        return Err(invalid("duplicate or excessive TLS extensions"));
    }
    for e in &tls.extensions {
        if grease(e.id) || (e.requires_server_name && e.id != 0) {
            return Err(invalid("invalid extension code or conditional SNI marker"));
        }
        captured(&e.body)?;
        if let Captured::Observed(body) | Captured::SourceDerived(body) = &e.body {
            if body.len() > 65_535 {
                return Err(invalid("extension body too large"));
            }
        }
    }
    let has = |id| tls.extensions.iter().any(|e| e.id == id);
    for (id, present) in [
        (10, !tls.groups.is_empty()),
        (13, !tls.signature_algorithms.is_empty()),
        (16, !tls.alpn.is_empty()),
        (27, !tls.certificate_compression.is_empty()),
        (43, !tls.supported_versions.is_empty()),
        (51, !tls.key_shares.is_empty()),
        (0xfe0d, tls.ech != Ech::Disabled),
    ] {
        if has(id) != present {
            return Err(invalid(
                "TLS structured fields contradict extension presence",
            ));
        }
    }
    if let Some(alps) = &tls.alps {
        if !matches!(alps.codepoint, 17513 | 17613)
            || alps.protocols.is_empty()
            || !unique(alps.protocols.iter().map(String::as_str))
            || alps.protocols.iter().any(|p| !tls.alpn.contains(p))
            || !has(alps.codepoint)
        {
            return Err(invalid(
                "ALPS codepoint/protocols must match extensions and ALPN",
            ));
        }
        let other = if alps.codepoint == 17513 {
            17613
        } else {
            17513
        };
        if has(other) {
            return Err(invalid("two ALPS codepoints"));
        }
    } else if has(17513) || has(17613) {
        return Err(invalid("ALPS extension without ALPS offer"));
    }
    Ok(())
}

fn extension_values(tls: &ClientHello) -> Result<(), ProfileError> {
    // Reject contradictory exact raw bodies for structured fields when no GREASE
    // insertion is needed. Dynamic bodies intentionally carry no exact bytes.
    for ext in &tls.extensions {
        let body = match &ext.body {
            Captured::Observed(body) | Captured::SourceDerived(body) => body,
            _ => continue,
        };
        let expected = match ext.id {
            10 if !tls.grease.group => Some(u16_list(&tls.groups)),
            13 if !tls.grease.signature_algorithm => Some(u16_list(&tls.signature_algorithms)),
            16 => Some(protocol_list(&tls.alpn)),
            43 if !tls.grease.version => {
                let mut bytes = vec![(tls.supported_versions.len() * 2) as u8];
                bytes.extend(
                    tls.supported_versions
                        .iter()
                        .flat_map(|id| id.to_be_bytes()),
                );
                Some(bytes)
            }
            27 => {
                let mut bytes = vec![(tls.certificate_compression.len() * 2) as u8];
                bytes.extend(
                    tls.certificate_compression
                        .iter()
                        .flat_map(|id| id.to_be_bytes()),
                );
                Some(bytes)
            }
            17513 | 17613 => tls.alps.as_ref().map(|a| protocol_list(&a.protocols)),
            _ => None,
        };
        if expected.is_some_and(|value| value != *body) {
            return Err(invalid(
                "exact TLS extension body contradicts its structured value",
            ));
        }
    }
    Ok(())
}

fn u16_list(values: &[u16]) -> Vec<u8> {
    let mut bytes = ((values.len() * 2) as u16).to_be_bytes().to_vec();
    bytes.extend(values.iter().flat_map(|id| id.to_be_bytes()));
    bytes
}

fn protocol_list(protocols: &[String]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for protocol in protocols {
        bytes.push(protocol.len() as u8);
        bytes.extend_from_slice(protocol.as_bytes());
    }
    let mut result = (bytes.len() as u16).to_be_bytes().to_vec();
    result.extend(bytes);
    result
}

pub(super) fn validate_h2(h2: &Http2) -> Result<(), ProfileError> {
    if h2.settings.is_empty()
        || h2.settings.len() > 256
        || !unique(h2.settings.iter().map(|s| s.id))
    {
        return Err(invalid("HTTP/2 SETTINGS empty, duplicated or excessive"));
    }
    for s in &h2.settings {
        if s.id > u64::from(u16::MAX)
            || s.value > u64::from(u32::MAX)
            || (matches!(s.id, 2 | 8 | 9) && s.value > 1)
            || (s.id == 4 && s.value > 0x7fff_ffff)
            || (s.id == 5 && !(16384..=16777215).contains(&s.value))
        {
            return Err(invalid("HTTP/2 SETTINGS value outside protocol bounds"));
        }
    }
    if h2.connection_window_increment == 0 || h2.connection_window_increment > 0x7fff_ffff - 65_535
    {
        return Err(invalid(
            "HTTP/2 initial connection window outside protocol bounds",
        ));
    }
    if h2
        .headers_priority
        .as_ref()
        .is_some_and(|p| p.dependency > 0x7fff_ffff)
    {
        return Err(invalid("HTTP/2 dependency exceeds 31 bits"));
    }
    if h2.pseudo_header_order.len() != 4
        || !unique(h2.pseudo_header_order.iter().map(String::as_str))
        || h2
            .pseudo_header_order
            .iter()
            .any(|h| ![":method", ":authority", ":scheme", ":path"].contains(&h.as_str()))
    {
        return Err(invalid(
            "HTTP/2 request pseudo-header set is incomplete or duplicated",
        ));
    }
    Ok(())
}

fn validate_quic(quic: &Quic) -> Result<(), ProfileError> {
    hello(&quic.tls)?;
    if quic.tls.alpn.iter().any(|p| !h3(p))
        || quic.tls.supported_versions != [0x0304]
        || quic
            .tls
            .cipher_suites
            .iter()
            .any(|c| !(0x1301..=0x1305).contains(c))
        || quic
            .tls
            .extensions
            .iter()
            .filter(|e| matches!(e.id, 57 | 0xffa5))
            .count()
            != 1
    {
        return Err(invalid(
            "QUIC requires h3 ALPN, TLS 1.3 ciphers/versions and transport extension",
        ));
    }
    if quic.transport_parameters.len() > 256
        || !unique(quic.transport_parameters.iter().map(|p| p.id))
    {
        return Err(invalid("duplicate or excessive QUIC transport parameters"));
    }
    order(&quic.transport_order)?;
    for p in &quic.transport_parameters {
        if p.id >= 1 << 62 {
            return Err(invalid("QUIC parameter ID exceeds varint"));
        }
        match &p.value {
            ParameterValue::Integer(v) if *v >= 1 << 62 => {
                return Err(invalid("QUIC parameter value exceeds varint"))
            }
            ParameterValue::Bytes(v) if v.len() > 65_535 => {
                return Err(invalid("QUIC parameter body too large"))
            }
            ParameterValue::Dynamic(reason) | ParameterValue::NotCaptured(reason) => text(reason)?,
            _ => (),
        }
    }
    if let Some(recipe) = &quic.legacy_recipe {
        super::super::validate_transport_recipe(recipe).map_err(ProfileError::Invalid)?;
        if !recipe.has_complete_recipe() {
            return Err(invalid("incomplete legacy QUIC recipe"));
        }
        validate_recipe_parameters(quic, recipe)?;
    }
    captured(&quic.http3_settings)?;
    if let Captured::Observed(settings) | Captured::SourceDerived(settings) = &quic.http3_settings {
        if settings.len() > 256
            || !unique(settings.iter().map(|s| s.id))
            || settings.iter().any(|s| {
                s.id >= 1 << 62
                    || s.value >= 1 << 62
                    || matches!(s.id, 2..=5)
                    || (matches!(s.id, 8 | 0x33) && s.value > 1)
            })
        {
            return Err(invalid("invalid HTTP/3 SETTINGS"));
        }
    }
    Ok(())
}

fn validate_recipe_parameters(
    quic: &Quic,
    recipe: &super::super::QuicTransport,
) -> Result<(), ProfileError> {
    for (id, expected) in [
        (1, recipe.max_idle_timeout_ms),
        (4, recipe.initial_max_data),
        (5, recipe.initial_max_stream_data),
        (6, recipe.initial_max_stream_data),
        (7, recipe.initial_max_stream_data),
        (8, recipe.initial_max_streams_bidi),
        (9, recipe.initial_max_streams_uni),
        (0x20, recipe.max_datagram_frame_size),
    ] {
        let actual = quic
            .transport_parameters
            .iter()
            .find(|p| p.id == id)
            .map(|p| &p.value);
        if actual != expected.map(ParameterValue::Integer).as_ref() {
            return Err(invalid("QUIC parameters contradict legacy endpoint recipe"));
        }
    }
    let ack = quic.transport_parameters.iter().find(|p| p.id == 0x0b);
    if ack.map(|p| &p.value)
        != recipe
            .max_ack_delay_ms
            .map(ParameterValue::Integer)
            .as_ref()
    {
        return Err(invalid(
            "QUIC max_ack_delay presence/value contradicts legacy recipe",
        ));
    }
    Ok(())
}

fn h3(value: &str) -> bool {
    value == "h3" || value.starts_with("h3-")
}

pub(super) fn header_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
        })
}

pub(super) fn identity_headers(data: &ProfileData) -> Result<(), ProfileError> {
    for header in &data.headers {
        let value = match &header.value {
            Captured::Observed(v) | Captured::SourceDerived(v) => v,
            _ => continue,
        };
        identity_value(&header.name, value, &data.id)?;
    }
    Ok(())
}

pub(super) fn identity_value(name: &str, value: &str, id: &ProfileId) -> Result<(), ProfileError> {
    if name == "user-agent" {
        let prefixes: &[&str] = match id.browser {
            Browser::Chrome => &["Chrome/", "CriOS/"],
            Browser::Firefox => &["Firefox/", "FxiOS/"],
            Browser::Safari => &["Version/"],
            Browser::Edge => &["Edg/", "EdgA/", "EdgiOS/"],
            Browser::Opera => &["OPR/", "OPiOS/"],
        };
        let major = id.version.components()[0];
        if !prefixes
            .iter()
            .any(|p| value.contains(&format!("{p}{major}.")))
        {
            return Err(invalid(
                "User-Agent browser/version contradicts profile identity",
            ));
        }
        let os_matches = match id.os {
            Os::Windows => value.contains("Windows NT"),
            Os::Macos => value.contains("Macintosh"),
            Os::Linux => value.contains("Linux") && !value.contains("Android"),
            Os::Android => value.contains("Android"),
            Os::Ios => value.contains("iPhone") || value.contains("iPad"),
        };
        if !os_matches {
            return Err(invalid("User-Agent OS contradicts profile identity"));
        }
    }
    if name == "sec-ch-ua-platform" {
        let expected = match id.os {
            Os::Windows => "\"Windows\"",
            Os::Macos => "\"macOS\"",
            Os::Linux => "\"Linux\"",
            Os::Android => "\"Android\"",
            Os::Ios => "\"iOS\"",
        };
        // An empty measured header asserts no platform; nonempty claims must agree.
        if !value.is_empty() && value != expected {
            return Err(invalid("client hint platform contradicts profile identity"));
        }
    }
    Ok(())
}
