//! Validation of schema-v2 evidence and its relationship to protocol data.
use super::check::{invalid, text};
use super::*;

pub(super) fn validate(data: &ProfileData) -> Result<(), ProfileError> {
    let Some(m) = &data.measurements else {
        return if data.schema == 1 {
            Ok(())
        } else {
            Err(invalid("schema 2 requires measurements"))
        };
    };
    if data.schema != 2 || m.artifacts.is_empty() || m.artifacts.len() > 512 {
        return Err(invalid(
            "measurement evidence requires schema 2 and bounded artifacts",
        ));
    }
    text(&m.environment)?;
    text(&m.mode)?;
    let mut files: Vec<&str> = Vec::new();
    for artifact in &m.artifacts {
        text(&artifact.file)?;
        if artifact.file.starts_with('/')
            || artifact
                .file
                .split('/')
                .any(|p| matches!(p, ".." | "." | ""))
            || artifact.file.contains(['\\', ':'])
            || files.contains(&artifact.file.as_str())
            || artifact.sha256.len() != 64
            || !artifact
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || artifact.surfaces.is_empty()
            || artifact
                .surfaces
                .iter()
                .any(|s| !["tcp", "http2", "quic", "identity"].contains(&s.as_str()))
        {
            return Err(invalid("invalid artifact path, SHA-256 or surface"));
        }
        files.push(artifact.file.as_str());
    }
    if !files.contains(&data.provenance.source.as_str()) {
        return Err(invalid("primary provenance must name a hashed artifact"));
    }
    super::sample_check::validate(m, &data.id)?;
    tls(&data.tls, &m.tcp, &m.field_samples, "tls")?;
    surface(&m.http2, data.http2.is_some())?;
    surface(&m.quic, data.quic.is_some())?;
    for (name, present) in [
        ("tcp", true),
        ("http2", data.http2.is_some()),
        ("quic", data.quic.is_some()),
    ] {
        if present
            && !m
                .artifacts
                .iter()
                .any(|a| a.surfaces.iter().any(|s| s == name))
        {
            return Err(invalid("observed surface lacks source artifact"));
        }
    }
    if let (Some(q), Captured::Observed(details)) = (&data.quic, &m.quic) {
        quic(q, details, &m.field_samples)?;
    }
    requests(data, m)?;
    captured(&m.http3)?;
    if let Some(q) = &data.quic {
        if q.http3_settings != m.http3 {
            return Err(invalid("HTTP/3 observation contradicts QUIC data"));
        }
    }
    Ok(())
}

fn surface<T>(value: &Captured<T>, present: bool) -> Result<(), ProfileError> {
    match (value, present) {
        (Captured::Observed(_), true) => Ok(()),
        (Captured::NotCaptured(reason), false) => text(reason),
        _ => Err(invalid(
            "surface must be observed or explicitly not captured",
        )),
    }
}

fn sourced_padding_orders(m: &TlsMeasurement, fields: &[FieldSamples], prefix: &str) -> bool {
    let varies = m.extension_orders.iter().any(|o| o.contains(&21))
        && m.extension_orders.iter().any(|o| !o.contains(&21));
    varies
        && fields
            .iter()
            .find(|f| f.field == format!("{prefix}.extension_order_with_grease"))
            .is_some_and(|field| {
                m.extension_orders.iter().all(|order| {
                    field.samples.iter().any(|sample| {
                        serde_json::from_value::<Vec<u16>>(sample.value.clone())
                            .is_ok_and(|value| value == *order)
                    })
                })
            })
}

fn tls(
    hello: &ClientHello,
    m: &TlsMeasurement,
    fields: &[FieldSamples],
    prefix: &str,
) -> Result<(), ProfileError> {
    text(&m.scope)?;
    captured(&m.ech_shapes)?;
    captured(&m.record_size_limit)?;
    captured(&m.delegated_credentials)?;
    captured(&m.x25519_shared_with_hybrid)?;
    if m.extension_orders.is_empty()
        || m.extension_orders.len() > 256
        || m.key_share_lengths.len() > 256
        || m.ech_extension_lengths.len() > 256
        || m.ech_kdf_aead.len() > 256
    {
        return Err(invalid("invalid TLS sample count"));
    }
    orders(hello, m, sourced_padding_orders(m, fields, prefix))?;
    let groups: Vec<_> = m
        .key_share_lengths
        .iter()
        .filter(|(g, _)| *g != 0x0a0a)
        .map(|(g, _)| *g)
        .collect();
    if groups != hello.key_shares
        || m.key_share_lengths.iter().any(|(_, len)| *len == 0)
        || (hello.ech == Ech::Disabled) != m.ech_extension_lengths.is_empty()
    {
        return Err(invalid("TLS sample contradicts key shares or ECH presence"));
    }
    Ok(())
}

fn orders(hello: &ClientHello, m: &TlsMeasurement, padding: bool) -> Result<(), ProfileError> {
    let ids: Vec<_> = hello.extensions.iter().map(|e| e.id).collect();
    for order in &m.extension_orders {
        if order.len() > 256
            || order.iter().filter(|id| **id == 0x0a0a).count()
                != usize::from(hello.grease.extensions)
            || order
                .iter()
                .any(|id| *id != 0x0a0a && !(padding && *id == 21) && !ids.contains(id))
            || ids
                .iter()
                .any(|id| *id != 0 && !(padding && *id == 21) && !order.contains(id))
        {
            return Err(invalid("TLS sample order contradicts extension membership"));
        }
    }
    for order in &m.extension_orders {
        match &hello.extension_order {
            Order::Fixed => {
                let actual: Vec<_> = order
                    .iter()
                    .filter(|id| **id != 0 && **id != 0x0a0a && !(padding && **id == 21))
                    .copied()
                    .collect();
                let expected: Vec<_> = ids
                    .iter()
                    .filter(|id| **id != 0 && !(padding && **id == 21))
                    .copied()
                    .collect();
                if actual != expected {
                    return Err(invalid("fixed TLS order differs from observed order"));
                }
            }
            Order::PermutedWithFixedTail(tail) if !order.ends_with(tail) => {
                return Err(invalid("observed TLS order contradicts fixed tail"))
            }
            _ => (),
        }
    }
    Ok(())
}

fn requests(data: &ProfileData, m: &Measurements) -> Result<(), ProfileError> {
    surface(&m.requests, data.http2.is_some())?;
    match &m.requests {
        Captured::Observed(requests) => {
            if requests.is_empty() || requests.len() > 32 {
                return Err(invalid("invalid request sample count"));
            }
            for (index, req) in requests.iter().enumerate() {
                text(&req.kind)?;
                if req.stream_id == 0
                    || req.stream_id % 2 == 0
                    || req.stream_id >= 1 << 31
                    || requests[..index].iter().any(|r| r.kind == req.kind)
                {
                    return Err(invalid("invalid request stream or duplicate request kind"));
                }
                captured(&req.priority)?;
                captured(&req.stream_window_increment)?;
                let mut h2 = data
                    .http2
                    .clone()
                    .ok_or_else(|| invalid("missing HTTP/2"))?;
                h2.pseudo_header_order = req.pseudo_header_order.clone();
                if let Captured::Observed(priority) = &req.priority {
                    h2.headers_priority = priority.clone();
                }
                super::check::validate_h2(&h2)?;
                let mut identity = data.clone();
                identity.headers = req.headers.clone();
                headers(&req.headers)?;
                super::check::identity_headers(&identity)?;
            }
            let nav = requests
                .iter()
                .find(|r| r.kind == "navigation")
                .ok_or_else(|| invalid("no representative navigation"))?;
            let hints: Vec<_> = nav
                .headers
                .iter()
                .filter(|h| h.name.starts_with("sec-ch-"))
                .cloned()
                .collect();
            let h2 = data
                .http2
                .as_ref()
                .ok_or_else(|| invalid("missing HTTP/2"))?;
            if data.headers != nav.headers
                || m.client_hints != Captured::Observed(hints)
                || h2.pseudo_header_order != nav.pseudo_header_order
                || nav.priority != Captured::Observed(h2.headers_priority.clone())
            {
                return Err(invalid(
                    "representative headers or Client Hints contradict navigation",
                ));
            }
        }
        Captured::NotCaptured(_) => {
            if !data.headers.is_empty() || !matches!(&m.client_hints, Captured::NotCaptured(_)) {
                return Err(invalid("headers without a request capture"));
            }
            captured(&m.client_hints)?;
        }
        _ => return Err(invalid("requests must be observed or missing")),
    }
    Ok(())
}

fn headers(headers: &[Header]) -> Result<(), ProfileError> {
    if headers.len() > 256 {
        return Err(invalid("too many request headers"));
    }
    for (index, h) in headers.iter().enumerate() {
        if !super::check::header_name(&h.name) || headers[..index].iter().any(|p| p.name == h.name)
        {
            return Err(invalid("invalid or duplicate request header"));
        }
        captured(&h.value)?;
        match &h.value {
            Captured::Observed(v) if v.len() > 16_384 || v.contains(['\r', '\n', '\0']) => {
                return Err(invalid("invalid request header value"))
            }
            Captured::SourceDerived(_) => {
                return Err(invalid("schema 2 request values require a capture"))
            }
            _ => (),
        }
    }
    Ok(())
}

fn captured<T>(value: &Captured<T>) -> Result<(), ProfileError> {
    if matches!(value, Captured::SourceDerived(_)) {
        return Err(invalid("schema 2 observation cannot be source-derived"));
    }
    super::check::captured(value)
}

fn quic(q: &Quic, details: &QuicMeasurement, fields: &[FieldSamples]) -> Result<(), ProfileError> {
    tls(&q.tls, &details.tls, fields, "quic.tls")?;
    if details.transport_orders.is_empty() || details.transport_orders.len() > 256 {
        return Err(invalid("missing or excessive observed TP orders"));
    }
    for order in &details.transport_orders {
        if order.len() > 256 || order.iter().any(|id| *id >= 1 << 62) {
            return Err(invalid("invalid TP order"));
        }
        if q.transport_parameters
            .iter()
            .any(|p| !order.contains(&p.id))
        {
            return Err(invalid("observed TP order omits a retained parameter"));
        }
    }
    captured(&details.first_flight)?;
    captured(&details.timing)?;
    if let Captured::Observed(packets) = &details.first_flight {
        flight(packets)?;
    }
    captured(&details.grease_parameters)?;
    Ok(())
}

/// Shared validation for representative and finite flight observations.
pub(super) fn flight(packets: &[InitialPacket]) -> Result<(), ProfileError> {
    if packets.is_empty() || packets.len() > 64 {
        return Err(invalid("invalid first flight sample"));
    }
    for p in packets {
        if p.datagram_size < 1200
            || p.datagram_size > 65527
            || p.dcid_length > 20
            || p.scid_length > 20
            || !(1..=4).contains(&p.packet_number_length)
            || p.packet_number >= 1 << 62
            || p.frames.len() > 512
            || p.trailing_zero_bytes > p.datagram_size
            || p.reserved_bits > 3
            || p.token_length > 65535
        {
            return Err(invalid("invalid Initial packet structure"));
        }
        for frame in &p.frames {
            match frame {
                InitialFrame::Crypto { offset, length }
                    if *length == 0 || *offset >= 1 << 62 || *length > 65535 =>
                {
                    return Err(invalid("invalid CRYPTO fragment"))
                }
                InitialFrame::Padding { length } if *length > u64::from(p.datagram_size) => {
                    return Err(invalid("invalid padding length"))
                }
                _ => (),
            }
        }
    }
    Ok(())
}
