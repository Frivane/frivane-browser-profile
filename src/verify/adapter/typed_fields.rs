//! Derived aliases and sourced finite alternatives for the typed measurement API.
use super::typed::captured;
use crate::verify::{model::put, Expectation, FieldOrigin, Result, Rule};
use crate::{Captured, Measurements, Profile, TlsMeasurement};

pub(super) fn tls_aliases(e: &mut Expectation, prefix: &str, t: &TlsMeasurement) -> Result<()> {
    if let Some(limit) = captured(
        e,
        &format!("{prefix}.record_size_limit"),
        &t.record_size_limit,
    ) {
        put(
            &mut e.fields,
            format!("{prefix}.record_size_limit"),
            limit.unwrap_or(0),
        );
    }
    put(
        &mut e.fields,
        format!("{prefix}.key_share_lengths"),
        t.key_share_lengths
            .iter()
            .filter(|(g, _)| *g != 0x0a0a)
            .collect::<Vec<_>>(),
    );
    // All alias values are projected from the same measured tuples, never defaults.
    if let Captured::Observed(shapes) = &t.ech_shapes {
        for (name, at) in [
            ("ech_kdf", 0),
            ("ech_aead", 1),
            ("ech_enc_len", 2),
            ("ech_payload_length", 3),
        ] {
            let values = shapes
                .iter()
                .map(|s| [s.0, s.1, s.2, s.3][at])
                .collect::<Vec<_>>();
            if values.is_empty() && at < 3 {
                put(&mut e.fields, format!("{prefix}.{name}"), 0);
            } else {
                super::typed_v2::samples(e, format!("{prefix}.{name}"), values)?;
            }
        }
    } else {
        // KDF/AEAD were retained even where public-key/payload bytes were not.
        for (name, values) in [
            (
                "ech_kdf",
                t.ech_kdf_aead.iter().map(|s| s.0).collect::<Vec<_>>(),
            ),
            (
                "ech_aead",
                t.ech_kdf_aead.iter().map(|s| s.1).collect::<Vec<_>>(),
            ),
        ] {
            super::typed_v2::samples(e, format!("{prefix}.{name}"), values)?;
        }
        for name in ["ech_enc_len", "ech_payload_length"] {
            e.origins.insert(
                format!("{prefix}.{name}"),
                FieldOrigin::NotCaptured(
                    "Original parsed artifact did not retain encapsulated key or payload lengths"
                        .into(),
                ),
            );
        }
    }
    Ok(())
}

pub(super) fn inventory(e: &mut Expectation, p: &Profile, m: &Measurements) -> Result<()> {
    for field in &m.field_samples {
        let values = field
            .samples
            .iter()
            .map(|s| s.value.clone())
            .collect::<Vec<_>>();
        // Do not filter or generalize these samples based on the reference being verified.
        super::typed_v2::samples(e, field.field.clone(), values)?;
        e.origins.insert(
            field.field.clone(),
            FieldOrigin::MeasuredSamples(
                field
                    .samples
                    .iter()
                    .flat_map(|s| {
                        s.sources
                            .iter()
                            .map(|a| format!("{} sha256:{}", a.file, a.sha256))
                    })
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect(),
            ),
        );
    }
    if let Some(hints) = captured(e, "http.client_hints", &m.client_hints) {
        for hint in hints {
            if let Some(value) =
                captured(e, &format!("http.client_hints.{}", hint.name), &hint.value)
            {
                put(
                    &mut e.fields,
                    format!("http.client_hints.{}", hint.name),
                    value,
                );
            }
        }
    }
    // These are acquisition-context fingerprints, not a browser identity.
    for name in [
        "http.method",
        "http.version",
        "http.ja4h",
        "http.ja4h_a",
        "http.ja4h_c",
        "http.ja4h_d",
    ] {
        e.origins.entry(name.into()).or_insert_with(|| FieldOrigin::Dynamic(
            "Request method, protocol, cookies, language and request shape require an explicit request context".into()));
    }
    let has_akamai_samples = m.field_samples.iter().any(|f| f.field == "http2.akamai");
    if let (Some(h), Some(priorities), false) = (
        p.http2(),
        m.field_samples
            .iter()
            .find(|f| f.field == "http2.priorities"),
        has_akamai_samples,
    ) {
        let settings = h
            .settings
            .iter()
            .map(|s| {
                Ok((
                    u16::try_from(s.id).map_err(|_| "H2 setting ID")?,
                    u32::try_from(s.value).map_err(|_| "H2 setting value")?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let values = priorities
            .samples
            .iter()
            .map(|s| {
                let priorities =
                    serde_json::from_value::<Vec<crate::verify::h2::Priority>>(s.value.clone())
                        .map_err(|_| "H2 priorities")?;
                crate::fingerprint::http::akamai(
                    &settings,
                    h.connection_window_increment,
                    &priorities,
                    &h.pseudo_header_order,
                )
                .ok_or_else(|| "invalid measured Akamai components".into())
            })
            .collect::<Result<Vec<_>>>()?;
        super::typed_v2::samples(e, "http2.akamai".into(), values)?;
    } else if !has_akamai_samples {
        e.origins.insert(
            "http2.akamai".into(),
            FieldOrigin::NotCaptured(
                "No complete H2 SETTINGS/PRIORITY/pseudo-header measurement for this exact profile"
                    .into(),
            ),
        );
    }
    // Endpoint/credential values stay dynamic in every independently observed request context.
    for field in &m.field_samples {
        let prefix = if field.field == "http.header_order" {
            Some("http")
        } else {
            field.field.strip_suffix(".header_order")
        };
        if let Some(prefix) = prefix {
            for sample in &field.samples {
                if let Some(names) = sample.value.as_array() {
                    for name in [
                        "origin",
                        "referer",
                        "host",
                        "alt-used",
                        "cookie",
                        "authorization",
                        "proxy-authorization",
                    ] {
                        if names.iter().any(|v| v.as_str() == Some(name)) {
                            e.origins.entry(format!("{prefix}.headers.{name}")).or_insert_with(||
                                FieldOrigin::Dynamic("Request endpoint or credential, not fixed browser identity".into()));
                        }
                    }
                }
            }
        }
    }
    // A version-information body is a decoded list, rather than opaque bytes.
    if let Some(Rule::ObservedSamples { values }) =
        e.rules.get("quic.transport.version_information")
    {
        let values = values
            .iter()
            .map(|v| {
                serde_json::Value::Array(
                    v.as_array()
                        .unwrap()
                        .iter()
                        .filter(|v| v.as_u64() != Some(0x0a0a0a0a))
                        .cloned()
                        .collect(),
                )
            })
            .collect::<Vec<_>>();
        super::typed_v2::samples(e, "quic.transport.0011".into(), values)?;
    }
    Ok(())
}
