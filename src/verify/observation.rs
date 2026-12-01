use crate::fingerprint::{family::Transport, wire};
use crate::verify::{
    model::{decode, put},
    Fields, Headers, Reference, Result,
};

impl Reference {
    /// Parse all supplied wire material into named fields. Malformed present data
    /// is an error; it never becomes a silently missing observation.
    pub fn fields(&self) -> Result<Fields> {
        if self.schema != 1 {
            return Err("unsupported reference schema".into());
        }
        self.provenance.validate()?;
        if self.client_hello.is_none()
            && self.http2_frames.is_none()
            && self.quic_crypto.is_none()
            && self.quic_transport_parameters.is_none()
            && self.headers.is_none()
            && self.http3.is_none()
            && self.quic_initial.is_none()
        {
            return Err("empty reference has no measured protocol evidence".into());
        }
        let mut f = Fields::new();
        put(&mut f, "identity.browser", &self.provenance.browser);
        put(&mut f, "identity.version", &self.provenance.version);
        put(&mut f, "identity.os", &self.provenance.os);
        if let Some(s) = &self.client_hello {
            hello_fields(&mut f, "tls", &decode(s)?, Transport::Tcp)?;
        }
        let mut tp = None;
        if let Some(datagrams) = &self.quic_initial {
            let datagrams = datagrams
                .iter()
                .map(|s| decode(s))
                .collect::<Result<Vec<_>>>()?;
            let explicit = self.quic_crypto.as_ref().map(|s| decode(s)).transpose()?;
            if explicit.is_none() {
                let hello = crate::verify::quic::client_crypto(&datagrams)?;
                let parsed = hello_fields(&mut f, "quic.tls", &hello, Transport::Quic)?;
                let mut params = parsed
                    .extensions
                    .into_iter()
                    .filter(|(id, _)| matches!(*id, 57 | 0xffa5));
                tp = params.next().map(|(_, v)| v);
                if params.next().is_some() {
                    return Err("ambiguous QUIC transport extensions".into());
                }
            }
            put(
                &mut f,
                "quic.initial.first_flight",
                crate::verify::quic_initial::flight(&datagrams, explicit.as_deref())?,
            );
        }
        if let Some(s) = &self.quic_crypto {
            let bytes = decode(s)?;
            let parsed = hello_fields(&mut f, "quic.tls", &bytes, Transport::Quic)?;
            let mut params = parsed
                .extensions
                .into_iter()
                .filter(|(id, _)| matches!(*id, 57 | 0xffa5));
            tp = params.next().map(|(_, v)| v);
            if params.next().is_some() {
                return Err("ambiguous QUIC transport extensions".into());
            }
            if tp.is_none() {
                return Err("QUIC ClientHello lacks transport parameters".into());
            }
        }
        if let Some(s) = &self.quic_transport_parameters {
            let explicit = decode(s)?;
            if tp.as_ref().is_some_and(|v| *v != explicit) {
                return Err("CRYPTO and explicit transport parameters disagree".into());
            }
            tp = Some(explicit);
        }
        if tp.is_some() {
            put(&mut f, "quic.surface", true);
        }
        if let Some(tp) = tp {
            transport(&mut f, &tp)?;
        }
        let mut headers = self.headers.clone();
        if let Some(s) = &self.http2_frames {
            let raw = decode(s)?;
            let parsed = crate::verify::h2::parse(&raw)?;
            for request in crate::verify::h2_requests::parse(&raw)? {
                let key = format!("http2.requests.{}", request.stream_id);
                put(
                    &mut f,
                    format!("{key}.pseudo_order"),
                    &request.headers.pseudo,
                );
                put(
                    &mut f,
                    format!("{key}.header_order"),
                    request
                        .headers
                        .ordinary
                        .iter()
                        .map(|(n, _)| n)
                        .collect::<Vec<_>>(),
                );
                put(&mut f, format!("{key}.priority"), request.priority);
                put(
                    &mut f,
                    format!("{key}.window_increment"),
                    request.window_increment,
                );
                for (name, _) in &request.headers.ordinary {
                    put(
                        &mut f,
                        format!("{key}.headers.{name}"),
                        request
                            .headers
                            .ordinary
                            .iter()
                            .filter(|(n, _)| n == name)
                            .map(|(_, v)| v)
                            .collect::<Vec<_>>(),
                    );
                }
            }
            put(&mut f, "http2.surface", true);
            if let Some(id) = parsed.first_stream_id {
                put(&mut f, "http2.first_stream_id", id);
            }
            put(&mut f, "http2.settings", &parsed.settings);
            put(&mut f, "http2.window_update", parsed.window);
            put(&mut f, "http2.priorities", &parsed.priorities);
            if let Some(priority) = parsed.headers_priority {
                put(&mut f, "http2.headers_priority", priority);
            }
            if let Some(measured) = parsed.headers {
                if let Some(explicit) = &headers {
                    if serde_json::to_value(explicit).ok() != serde_json::to_value(&measured).ok() {
                        return Err("HPACK and explicit headers disagree".into());
                    }
                }
                headers = Some(measured);
            }
            // Without HEADERS the pseudo-header suffix is unknown; never invent it.
            if let Some(h) = &headers {
                if h.version == "2" {
                    put(
                        &mut f,
                        "http2.akamai",
                        crate::fingerprint::http::akamai(
                            &parsed.settings,
                            parsed.window,
                            &parsed.priorities,
                            &h.pseudo,
                        )
                        .ok_or("invalid Akamai components")?,
                    );
                }
            }
        }
        if let Some(h3) = &self.http3 {
            let parsed = crate::verify::h3::parse(h3)?;
            put(&mut f, "http3.settings", &parsed.settings);
            if let Some(explicit) = &headers {
                if serde_json::to_value(explicit).ok() != serde_json::to_value(&parsed.headers).ok()
                {
                    return Err("QPACK and explicit headers disagree".into());
                }
            }
            headers = Some(parsed.headers);
        }
        if let Some(h) = headers {
            header_fields(&mut f, &h)?;
        }
        Ok(f)
    }
}
fn hello_fields(
    f: &mut Fields,
    prefix: &str,
    bytes: &[u8],
    t: Transport,
) -> Result<wire::WireHello> {
    let h = wire::client_hello(bytes, t).ok_or("invalid complete ClientHello")?;
    let mut semantic = serde_json::to_value(&h.family).map_err(|_| "serialization")?;
    // Sorted family lists cannot validate cipher preference or extension ordering.
    semantic
        .as_object_mut()
        .expect("family object")
        .remove("cipher_suites");
    semantic
        .as_object_mut()
        .expect("family object")
        .remove("extensions");
    for (key, value) in semantic.as_object().expect("family object") {
        put(f, format!("{prefix}.{key}"), value);
    }
    put(f, format!("{prefix}.cipher_order"), &h.cipher_order);
    put(f, format!("{prefix}.extensions"), &h.extension_order);
    put(f, format!("{prefix}.grease_ciphers"), h.grease_ciphers);
    put(
        f,
        format!("{prefix}.grease_extensions"),
        h.grease_extensions,
    );
    put(
        f,
        format!("{prefix}.grease_cipher_positions"),
        &h.grease_cipher_positions,
    );
    put(
        f,
        format!("{prefix}.grease_extension_positions"),
        &h.grease_extension_positions,
    );
    put(
        f,
        format!("{prefix}.session_id_length"),
        h.session_id_length,
    );
    put(
        f,
        format!("{prefix}.compression_methods"),
        &h.compression_methods,
    );
    let mut order = h.extension_order.clone();
    for pos in &h.grease_extension_positions {
        order.insert(*pos, 0x0a0a);
    }
    put(f, format!("{prefix}.extension_order_with_grease"), order);
    let shares = h
        .extensions
        .iter()
        .find(|(id, _)| *id == 51)
        .map(|(_, body)| {
            crate::fingerprint::tls::parse_key_share_client_hello(body).ok_or("invalid key shares")
        })
        .transpose()?
        .unwrap_or_default();
    put(
        f,
        format!("{prefix}.key_share_lengths_with_grease"),
        shares
            .iter()
            .map(|s| {
                (
                    if wire::is_grease(s.group) {
                        0x0a0a
                    } else {
                        s.group
                    },
                    s.key_exchange.len(),
                )
            })
            .collect::<Vec<_>>(),
    );
    let hybrid = shares.iter().find(|s| s.group == 0x11ec);
    let x25519 = shares.iter().find(|s| s.group == 29);
    if let (Some(a), Some(b)) = (hybrid, x25519) {
        put(
            f,
            format!("{prefix}.x25519_shared_with_hybrid"),
            a.key_exchange.ends_with(&b.key_exchange),
        );
    }
    let mut shapes = Vec::<(u16, u16, usize, usize)>::new();
    if let Some((_, body)) = h.extensions.iter().find(|(id, _)| *id == 65037) {
        if body.first() == Some(&0) && body.len() >= 8 {
            let enc_len = usize::from(u16::from_be_bytes([body[6], body[7]]));
            let at = 8 + enc_len;
            let len = body.get(at..at + 2).ok_or("short ECH payload length")?;
            shapes.push((
                u16::from_be_bytes([body[1], body[2]]),
                u16::from_be_bytes([body[3], body[4]]),
                enc_len,
                usize::from(u16::from_be_bytes([len[0], len[1]])),
            ));
        }
    }
    put(f, format!("{prefix}.ech_shape"), shapes.first());
    let ech_body = h
        .extensions
        .iter()
        .find(|(id, _)| *id == 65037)
        .map(|(_, b)| b);
    put(
        f,
        format!("{prefix}.ech_extension_length"),
        ech_body.map(|b| b.len()),
    );
    put(
        f,
        format!("{prefix}.ech_kdf_aead"),
        shapes.first().map(|s| (s.0, s.1)),
    );
    let record_limit = h
        .extensions
        .iter()
        .find(|(id, _)| *id == 28)
        .map(|(_, b)| {
            if b.len() == 2 {
                Ok(u16::from_be_bytes([b[0], b[1]]))
            } else {
                Err("invalid record size limit")
            }
        })
        .transpose()?;
    put(
        f,
        format!("{prefix}.record_size_limit_observed"),
        record_limit,
    );
    let delegated = h
        .extensions
        .iter()
        .find(|(id, _)| *id == 34)
        .map(|(_, body)| {
            if body.len() < 2
                || usize::from(u16::from_be_bytes([body[0], body[1]])) != body.len() - 2
                || !(body.len() - 2).is_multiple_of(2)
            {
                return Err("invalid delegated credentials");
            }
            Ok(body[2..]
                .chunks_exact(2)
                .map(|v| u16::from_be_bytes([v[0], v[1]]))
                .collect::<Vec<_>>())
        })
        .transpose()?
        .unwrap_or_default();
    put(f, format!("{prefix}.delegated_credentials"), delegated);
    for (id, body) in &h.extensions {
        if *id == 11 {
            put(
                f,
                format!("{prefix}.ec_point_formats"),
                crate::fingerprint::tls::parse_ec_point_formats_list(body)
                    .ok_or("invalid EC point formats")?,
            );
        }
        if *id == 51 {
            let shares = crate::fingerprint::tls::parse_key_share_client_hello(body)
                .ok_or("invalid key shares")?;
            put(
                f,
                format!("{prefix}.key_share_lengths"),
                shares
                    .iter()
                    .filter(|s| !wire::is_grease(s.group))
                    .map(|s| (s.group, s.key_exchange.len()))
                    .collect::<Vec<_>>(),
            );
            put(
                f,
                format!("{prefix}.grease_key_share_positions"),
                shares
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| wire::is_grease(s.group))
                    .map(|(i, _)| i)
                    .collect::<Vec<_>>(),
            );
        }
        if *id == 65037 && body.first() == Some(&0) {
            let ech = crate::fingerprint::tls::parse_encrypted_client_hello(body)
                .ok_or("invalid ECH outer")?;
            put(f, format!("{prefix}.ech_payload_length"), ech.payload.len());
        }
        for (kind, label, skip) in [
            (10, "group", 2usize),
            (13, "signature_algorithm", 2),
            (43, "version", 1),
        ] {
            if *id == kind {
                let words = body.get(skip..).ok_or("invalid GREASE vector")?;
                let positions = words
                    .chunks_exact(2)
                    .enumerate()
                    .filter(|(_, v)| wire::is_grease(u16::from_be_bytes([v[0], v[1]])))
                    .map(|(i, _)| i)
                    .collect::<Vec<_>>();
                put(f, format!("{prefix}.grease_{label}_positions"), positions);
            }
        }
        // Known semantic fields already decoded; SNI/key/ECH payloads are random or sensitive.
        if ![
            0, 10, 11, 13, 16, 27, 28, 41, 43, 45, 51, 57, 17513, 17613, 65037, 0xffa5,
        ]
        .contains(id)
        {
            put(f, format!("{prefix}.extension.{id:04x}"), hex::encode(body));
        }
    }
    Ok(h)
}
fn transport(f: &mut Fields, bytes: &[u8]) -> Result<()> {
    let params = crate::verify::quic::transport_parameters(bytes)?;
    let ids: Vec<_> = params
        .iter()
        .filter(|(id, _)| !crate::verify::quic::is_grease_parameter(*id))
        .map(|(id, _)| *id)
        .collect();
    put(f, "quic.transport.order", ids);
    put(
        f,
        "quic.transport.reserved_aliases",
        params
            .iter()
            .filter(|(id, _)| {
                crate::verify::quic::is_reserved_parameter(*id)
                    && !crate::verify::quic::is_grease_parameter(*id)
            })
            .map(|(id, _)| *id)
            .collect::<Vec<_>>(),
    );
    put(
        f,
        "quic.transport.order_with_grease",
        params.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
    );
    put(
        f,
        "quic.transport.grease_parameters",
        params
            .iter()
            .filter(|(id, _)| crate::verify::quic::is_grease_parameter(*id))
            .map(|(id, b)| (*id, b.len()))
            .collect::<Vec<_>>(),
    );
    let versions = params
        .iter()
        .find(|(id, _)| *id == 0x11)
        .map(|(_, body)| {
            body.chunks_exact(4)
                .map(|v| {
                    let n = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
                    if n & 0x0f0f0f0f == 0x0a0a0a0a {
                        0x0a0a0a0a
                    } else {
                        n
                    }
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    put(f, "quic.transport.version_information", versions);
    put(
        f,
        "quic.transport.grease_count",
        params
            .iter()
            .filter(|(id, _)| crate::verify::quic::is_grease_parameter(*id))
            .count(),
    );
    for id in [11u64, 14, 0x11, 0x3127, 0x3128, 0xff02de1a] {
        put(
            f,
            format!("quic.transport.has.{id:04x}"),
            params.iter().any(|(key, _)| *key == id),
        );
    }
    for (id, value) in params {
        if crate::verify::quic::is_grease_parameter(id) {
            continue;
        }
        let key = format!("quic.transport.{id:04x}");
        if matches!(
            id,
            1 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 14 | 32 | 0x3127 | 0xff02de1a
        ) {
            let mut pos = 0;
            let number = crate::verify::quic::varint(&value, &mut pos)?;
            if pos != value.len() {
                return Err("trailing transport integer bytes".into());
            }
            put(f, key, number);
        } else if id == 0x11 {
            if value.len() < 4 || !value.len().is_multiple_of(4) {
                return Err("invalid version information".into());
            }
            let versions: Vec<_> = value
                .chunks_exact(4)
                .map(|v| u32::from_be_bytes(v.try_into().expect("four bytes")))
                .filter(|v| v & 0x0f0f0f0f != 0x0a0a0a0a)
                .collect();
            put(f, key, versions);
        } else {
            put(f, key, hex::encode(value));
        }
    }
    Ok(())
}
fn header_fields(f: &mut Fields, h: &Headers) -> Result<()> {
    if matches!(h.version.as_str(), "2" | "3") {
        let names = h.pseudo.iter().collect::<std::collections::BTreeSet<_>>();
        if names.len() != h.pseudo.len()
            || !names.iter().any(|n| n.as_str() == ":method")
            || h.method != "CONNECT"
                && (!names.iter().any(|n| n.as_str() == ":scheme")
                    || !names.iter().any(|n| n.as_str() == ":path"))
            || names.iter().any(|n| {
                !matches!(
                    n.as_str(),
                    ":method" | ":scheme" | ":path" | ":authority" | ":protocol"
                )
            })
        {
            return Err("invalid explicit request pseudo-headers".into());
        }
    }

    let ja4h = crate::fingerprint::http::ja4h(&h.method, &h.version, &h.ordinary)
        .ok_or("invalid request headers")?;
    put(f, "http.method", &h.method);
    put(f, "http.version", &h.version);
    put(f, "http.pseudo_order", &h.pseudo);
    put(
        f,
        "http.header_order",
        h.ordinary.iter().map(|(n, _)| n).collect::<Vec<_>>(),
    );
    put(
        f,
        "http.client_hints",
        h.ordinary
            .iter()
            .filter(|(n, _)| n.starts_with("sec-ch-"))
            .map(|(n, v)| (n, v))
            .collect::<Vec<_>>(),
    );
    for (name, value) in h.ordinary.iter().filter(|(n, _)| n.starts_with("sec-ch-")) {
        put(f, format!("http.client_hints.{name}"), value);
    }
    // Values are available for exact comparison, but never duplicated in text reports.
    let mut names = std::collections::BTreeSet::new();
    for (name, _) in &h.ordinary {
        names.insert(name);
    }
    for name in names {
        put(
            f,
            format!("http.headers.{name}"),
            h.ordinary
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, v)| v)
                .collect::<Vec<_>>(),
        );
    }
    for (part, value) in ["a", "b", "c", "d"].iter().zip(ja4h.split('_')) {
        put(f, format!("http.ja4h_{part}"), value);
    }
    put(f, "http.ja4h", ja4h);
    Ok(())
}
