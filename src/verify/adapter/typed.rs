//! Adapter for the companion immutable Profile API. Only public getters/types.
use crate::fingerprint::family::{ClientHelloFamily, Transport};
use crate::verify::{model::put, Expectation, FieldOrigin, Fields, Result, Rule};
use crate::{Browser, Captured, Channel, ClientHello, Ech, Order, Os, ParameterValue, Profile};
use std::collections::BTreeMap;

/// Convert a validated typed profile for a concrete SNI-presence context.
/// Dynamic and NotCaptured fields remain missing, never wildcard matches.
pub fn profile(p: &Profile, sni: bool) -> Result<Expectation> {
    let mut e = Expectation {
        schema: 1,
        profile_id: p.id().to_string(),
        fields: Fields::new(),
        rules: BTreeMap::new(),
        origins: BTreeMap::new(),
        notes: p.data().not_captured.clone(),
    };
    let browser = match p.id().browser {
        Browser::Chrome => "chrome",
        Browser::Firefox => "firefox",
        Browser::Safari => "safari",
        Browser::Edge => "edge",
        Browser::Opera => "opera",
    };
    let os = match p.id().os {
        Os::Windows => "windows",
        Os::Macos => "macos",
        Os::Linux => "linux",
        Os::Android => "android",
        Os::Ios => "ios",
    };
    put(&mut e.fields, "identity.browser", browser);
    put(
        &mut e.fields,
        "identity.version",
        p.id().version.to_string(),
    );
    put(&mut e.fields, "identity.os", os);
    // Channel is selection metadata: captures cannot determine it from TLS alone.
    let channel = match p.id().channel {
        Channel::Stable => "stable",
        Channel::Beta => "beta",
        Channel::Dev => "dev",
        Channel::Canary => "canary",
        Channel::Nightly => "nightly",
        Channel::Esr => "esr",
    };
    e.notes.push(format!(
        "Exact selection channel: {channel}; wire capture does not establish channel"
    ));
    hello(&mut e, "tls", p.tls(), Transport::Tcp, sni)?;
    if let Some(h) = p.http2() {
        put(
            &mut e.fields,
            "http2.settings",
            h.settings
                .iter()
                .map(|s| (s.id, s.value))
                .collect::<Vec<_>>(),
        );
        put(
            &mut e.fields,
            "http2.window_update",
            h.connection_window_increment,
        );
        if let Some(priority) = &h.headers_priority {
            put(
                &mut e.fields,
                "http2.headers_priority",
                (priority.exclusive, priority.dependency, priority.weight),
            );
        }
        put(&mut e.fields, "http.pseudo_order", &h.pseudo_header_order);
    }
    put(
        &mut e.fields,
        "http.header_order",
        p.headers().iter().map(|h| &h.name).collect::<Vec<_>>(),
    );
    for h in p.headers() {
        let key = format!("http.headers.{}", h.name);
        let v = captured(&mut e, &key, &h.value);
        if let Some(value) = v {
            put(&mut e.fields, key, vec![value]);
        }
    }
    if let Some(q) = p.quic() {
        hello(&mut e, "quic.tls", &q.tls, Transport::Quic, sni)?;
        for id in [11u64, 14, 0x11, 0x3127, 0x3128, 0xff02de1a] {
            put(
                &mut e.fields,
                format!("quic.transport.has.{id:04x}"),
                q.transport_parameters.iter().any(|tp| tp.id == id),
            );
        }
        put(
            &mut e.fields,
            "quic.transport.reserved_aliases",
            q.transport_parameters
                .iter()
                .filter(|tp| {
                    crate::verify::quic::is_reserved_parameter(tp.id)
                        && !crate::verify::quic::is_grease_parameter(tp.id)
                })
                .map(|tp| tp.id)
                .collect::<Vec<_>>(),
        );
        for tp in &q.transport_parameters {
            let key = format!("quic.transport.{:04x}", tp.id);
            match &tp.value {
                ParameterValue::Integer(n) => put(&mut e.fields, key, n),
                ParameterValue::Bytes(b) if tp.id == 0x11 => {
                    if b.len() < 4 || !b.len().is_multiple_of(4) {
                        return Err("invalid profile version-information body".into());
                    }
                    put(
                        &mut e.fields,
                        key,
                        b.chunks_exact(4)
                            .map(|v| u32::from_be_bytes(v.try_into().unwrap()))
                            .filter(|v| v & 0x0f0f0f0f != 0x0a0a0a0a)
                            .collect::<Vec<_>>(),
                    );
                }
                ParameterValue::Bytes(b) => put(&mut e.fields, key, hex::encode(b)),
                ParameterValue::Dynamic(reason) => {
                    e.origins.insert(key, FieldOrigin::Dynamic(reason.clone()));
                }
                ParameterValue::NotCaptured(reason) => {
                    e.origins
                        .insert(key, FieldOrigin::NotCaptured(reason.clone()));
                }
            }
        }
        let order = q
            .transport_parameters
            .iter()
            .filter(|p| !crate::verify::quic::is_grease_parameter(p.id))
            .map(|p| p.id)
            .collect::<Vec<_>>();
        match &q.transport_order {
            Order::Fixed => put(&mut e.fields, "quic.transport.order", &order),
            Order::Permuted => {
                put(&mut e.fields, "quic.transport.order", &order);
                e.rules
                    .insert("quic.transport.order".into(), Rule::UnorderedIds);
            }
            Order::PermutedWithFixedTail(_) => {
                return Err("fixed-tail TLS order cannot describe transport parameters".into())
            }
            Order::NotCaptured(reason) => {
                e.origins.insert(
                    "quic.transport.order".into(),
                    FieldOrigin::NotCaptured(reason.clone()),
                );
            }
        }
        if let Some(recipe) = &q.legacy_recipe {
            super::transport(&mut e, recipe);
        }
        let h3 = captured(&mut e, "http3.settings", &q.http3_settings);
        if let Some(settings) = h3 {
            put(
                &mut e.fields,
                "http3.settings",
                settings.iter().map(|s| (s.id, s.value)).collect::<Vec<_>>(),
            );
        }
    }
    super::header_hash(
        &mut e,
        &p.headers()
            .iter()
            .map(|h| h.name.clone())
            .collect::<Vec<_>>(),
    )?;
    if let Some(measured) = p.measurements() {
        super::typed_v2::measurement(&mut e, p, measured, sni)?;
        for key in e.fields.keys() {
            if !key.starts_with("identity.") && !key.contains("ja4") {
                e.origins
                    .entry(key.clone())
                    .or_insert(FieldOrigin::Observed);
            }
        }
    }
    for key in e.fields.keys() {
        e.origins
            .entry(key.clone())
            .or_insert(FieldOrigin::SourceDerived);
    }
    Ok(e)
}
pub(super) fn captured<T: Clone>(e: &mut Expectation, key: &str, v: &Captured<T>) -> Option<T> {
    let (origin, value) = match v {
        Captured::Observed(v) => (FieldOrigin::Observed, Some(v.clone())),
        Captured::SourceDerived(v) => (FieldOrigin::SourceDerived, Some(v.clone())),
        Captured::Dynamic(reason) => (FieldOrigin::Dynamic(reason.clone()), None),
        Captured::NotCaptured(reason) => (FieldOrigin::NotCaptured(reason.clone()), None),
    };
    e.origins.insert(key.into(), origin);
    value
}
fn hello(
    e: &mut Expectation,
    prefix: &str,
    t: &ClientHello,
    transport: Transport,
    sni: bool,
) -> Result<()> {
    let ext = t
        .extensions
        .iter()
        .filter(|x| sni || !x.requires_server_name)
        .collect::<Vec<_>>();
    let ids = ext.iter().map(|x| x.id).collect::<Vec<_>>();
    let mut family = ClientHelloFamily::unobserved();
    family.legacy_version = 0x0303;
    family.supported_versions = t.supported_versions.clone();
    family.cipher_suites = t.cipher_suites.clone();
    family.extensions = ids.clone();
    family.signature_algorithms = t.signature_algorithms.clone();
    family.sni_present = ids.contains(&0);
    family.alpn = t.alpn.clone();
    for (key, value) in [
        ("legacy_version", serde_json::json!(family.legacy_version)),
        (
            "supported_versions",
            serde_json::json!(t.supported_versions),
        ),
        ("cipher_order", serde_json::json!(t.cipher_suites)),
        ("supported_groups", serde_json::json!(t.groups)),
        ("key_share_groups", serde_json::json!(t.key_shares)),
        (
            "signature_algorithms",
            serde_json::json!(t.signature_algorithms),
        ),
        (
            "compress_certificate",
            serde_json::json!(t.certificate_compression),
        ),
        ("alpn", serde_json::json!(t.alpn)),
        ("sni_present", serde_json::json!(family.sni_present)),
        (
            "grease_ciphers",
            serde_json::json!(u8::from(t.grease.cipher)),
        ),
        ("grease_extensions", serde_json::json!(t.grease.extensions)),
        ("ja4", serde_json::json!(family.recompute_ja4(transport))),
    ] {
        put(&mut e.fields, format!("{prefix}.{key}"), value);
    }
    put(
        &mut e.fields,
        format!("{prefix}.grease_cipher_positions"),
        if t.grease.cipher {
            vec![0usize]
        } else {
            vec![]
        },
    );
    put(
        &mut e.fields,
        format!("{prefix}.grease_extension_positions"),
        if t.grease.extensions == 2 {
            vec![0usize, ids.len() + 1]
        } else {
            vec![]
        },
    );
    for (label, present) in [
        ("group", t.grease.group),
        ("signature_algorithm", t.grease.signature_algorithm),
        ("version", t.grease.version),
        ("key_share", t.grease.key_share),
    ] {
        put(
            &mut e.fields,
            format!("{prefix}.grease_{label}_positions"),
            if present { vec![0usize] } else { vec![] },
        );
    }
    let key = format!("{prefix}.extensions");
    match &t.extension_order {
        Order::Fixed => put(&mut e.fields, &key, &ids),
        Order::Permuted => {
            put(&mut e.fields, &key, &ids);
            e.rules.insert(
                key,
                Rule::PermutedExtensions {
                    fixed_tail: Vec::new(),
                },
            );
        }
        Order::PermutedWithFixedTail(tail) => {
            put(&mut e.fields, &key, &ids);
            e.rules.insert(
                key,
                Rule::PermutedExtensions {
                    fixed_tail: tail.clone(),
                },
            );
        }
        Order::NotCaptured(reason) => {
            e.origins
                .insert(key, FieldOrigin::NotCaptured(reason.clone()));
        }
    }
    put(
        &mut e.fields,
        format!("{prefix}.ech_kind"),
        match t.ech {
            Ech::Disabled => "absent",
            Ech::Grease => "outer",
            Ech::Configured => "outer",
        },
    );
    put(
        &mut e.fields,
        format!("{prefix}.application_settings"),
        t.alps
            .as_ref()
            .map(|a| a.protocols.clone())
            .unwrap_or_default(),
    );
    // Record origin even for structured/dynamic extension bodies. Structured fields
    // above verify their content; opaque captured bodies receive exact comparison.
    for x in ext {
        if [
            0, 10, 11, 13, 16, 27, 28, 41, 43, 45, 51, 57, 17513, 17613, 65037, 0xffa5,
        ]
        .contains(&x.id)
        {
            continue;
        }
        let key = format!("{prefix}.extension.{:04x}", x.id);
        if let Some(body) = captured(e, &key, &x.body) {
            put(&mut e.fields, key, hex::encode(body));
        }
    }
    Ok(())
}
