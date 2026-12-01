//! V2 measurement bridge. No source fixture or internal recipe types are read.
use super::typed::captured;
use crate::verify::{model::put, Expectation, FieldOrigin, Result, Rule};
use crate::{Captured, Measurements, Profile, TlsMeasurement};
pub(super) fn samples<T: serde::Serialize>(
    e: &mut Expectation,
    key: String,
    values: Vec<T>,
) -> Result<()> {
    let values = values
        .into_iter()
        .map(serde_json::to_value)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| "sample encoding")?;
    if let Some(first) = values.first() {
        put(&mut e.fields, &key, first);
        e.rules
            .insert(key.clone(), Rule::ObservedSamples { values });
        e.origins.insert(key, FieldOrigin::Observed);
    }
    Ok(())
}
fn tls(e: &mut Expectation, prefix: &str, t: &TlsMeasurement, sni: bool) -> Result<()> {
    super::typed_fields::tls_aliases(e, prefix, t)?;
    let orders = t
        .extension_orders
        .iter()
        .map(|order| {
            order
                .iter()
                .copied()
                .filter(|id| sni || *id != 0)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    // Use the profile's explicit permutation rule for Chromium; fixed/sample orders
    // retain exact measured alternatives. Sample permutations never become wildcards.
    let key = format!("{prefix}.extension_order_with_grease");
    samples(e, key, orders)?;
    put(
        &mut e.fields,
        format!("{prefix}.key_share_lengths_with_grease"),
        &t.key_share_lengths,
    );
    if let Some(shapes) = captured(e, &format!("{prefix}.ech_shape"), &t.ech_shapes) {
        if shapes.is_empty() {
            put(
                &mut e.fields,
                format!("{prefix}.ech_shape"),
                Option::<u8>::None,
            );
        } else {
            samples(e, format!("{prefix}.ech_shape"), shapes)?;
        }
    }
    if t.ech_extension_lengths.is_empty() {
        put(
            &mut e.fields,
            format!("{prefix}.ech_extension_length"),
            Option::<u8>::None,
        );
    } else {
        samples(
            e,
            format!("{prefix}.ech_extension_length"),
            t.ech_extension_lengths.clone(),
        )?;
    }
    if t.ech_kdf_aead.is_empty() {
        put(
            &mut e.fields,
            format!("{prefix}.ech_kdf_aead"),
            Option::<u8>::None,
        );
    } else {
        samples(e, format!("{prefix}.ech_kdf_aead"), t.ech_kdf_aead.clone())?;
    }
    for (key, value) in [
        (
            format!("{prefix}.record_size_limit_observed"),
            captured(
                e,
                &format!("{prefix}.record_size_limit_observed"),
                &t.record_size_limit,
            )
            .map(serde_json::to_value),
        ),
        (
            format!("{prefix}.delegated_credentials"),
            captured(
                e,
                &format!("{prefix}.delegated_credentials"),
                &t.delegated_credentials,
            )
            .map(serde_json::to_value),
        ),
        (
            format!("{prefix}.x25519_shared_with_hybrid"),
            captured(
                e,
                &format!("{prefix}.x25519_shared_with_hybrid"),
                &t.x25519_shared_with_hybrid,
            )
            .map(serde_json::to_value),
        ),
    ] {
        if let Some(value) = value {
            put(
                &mut e.fields,
                key,
                value.map_err(|_| "measurement encoding")?,
            );
        }
    }
    e.notes.push(format!("{prefix} capture scope: {}", t.scope));
    Ok(())
}
pub(super) fn measurement(
    e: &mut Expectation,
    p: &Profile,
    m: &Measurements,
    sni: bool,
) -> Result<()> {
    tls(e, "tls", &m.tcp, sni)?;
    if captured(e, "http2.surface", &m.http2).is_some() {
        put(&mut e.fields, "http2.surface", true);
    }
    if let Some(q) = captured(e, "quic.surface", &m.quic) {
        put(&mut e.fields, "quic.surface", true);
        tls(e, "quic.tls", &q.tls, sni)?;
        samples(
            e,
            "quic.transport.grease_count".into(),
            q.transport_orders
                .iter()
                .map(|o| {
                    o.iter()
                        .filter(|id| crate::verify::quic::is_grease_parameter(**id))
                        .count()
                })
                .collect::<Vec<_>>(),
        )?;
        samples(
            e,
            "quic.transport.order_with_grease".into(),
            q.transport_orders.clone(),
        )?;
        if q.version_information.is_empty() {
            put(
                &mut e.fields,
                "quic.transport.version_information",
                Vec::<u32>::new(),
            );
        } else {
            samples(
                e,
                "quic.transport.version_information".into(),
                q.version_information.clone(),
            )?;
        }
        if let Some(grease) = captured(e, "quic.transport.grease_parameters", &q.grease_parameters)
        {
            if grease.is_empty() {
                put(
                    &mut e.fields,
                    "quic.transport.grease_parameters",
                    Vec::<(u64, u16)>::new(),
                );
            } else {
                samples(
                    e,
                    "quic.transport.grease_parameters".into(),
                    grease.into_iter().map(|p| vec![p]).collect(),
                )?;
            }
        }

        if let Some(flight) = captured(e, "quic.initial.first_flight", &q.first_flight) {
            put(&mut e.fields, "quic.initial.first_flight", flight);
        }
    }
    if let Some(settings) = captured(e, "http3.settings", &m.http3) {
        put(
            &mut e.fields,
            "http3.settings",
            settings.iter().map(|s| (s.id, s.value)).collect::<Vec<_>>(),
        );
    }
    // Dynamic/missing values are already preserved by the generic header bridge.
    // V2 legacy-facing projection is navigation; make that selection explicit.
    e.notes.push(format!(
        "Capture mode: {}; environment: {}",
        m.mode, m.environment
    ));
    if let Captured::Observed(requests) | Captured::SourceDerived(requests) = &m.requests {
        for request in requests {
            let key = format!("http2.requests.{}", request.stream_id);
            put(
                &mut e.fields,
                format!("{key}.pseudo_order"),
                &request.pseudo_header_order,
            );
            put(
                &mut e.fields,
                format!("{key}.header_order"),
                request.headers.iter().map(|h| &h.name).collect::<Vec<_>>(),
            );
            if let Some(priority) = captured(e, &format!("{key}.priority"), &request.priority) {
                put(
                    &mut e.fields,
                    format!("{key}.priority"),
                    priority.map(|p| (p.exclusive, p.dependency, p.weight)),
                );
            }
            if let Some(window) = captured(
                e,
                &format!("{key}.window_increment"),
                &request.stream_window_increment,
            ) {
                put(&mut e.fields, format!("{key}.window_increment"), window);
            }
            for header in &request.headers {
                let key = format!("{key}.headers.{}", header.name);
                if let Some(value) = captured(e, &key, &header.value) {
                    put(&mut e.fields, key, vec![value]);
                }
            }
        }
        if let Some(nav) = requests.iter().find(|r| r.kind == "navigation") {
            put(&mut e.fields, "http2.first_stream_id", nav.stream_id);
        }
    }
    if let Some(hints) = captured(e, "http.client_hints", &m.client_hints) {
        let mut values = Vec::new();
        let mut complete = true;
        for hint in hints {
            if let Some(value) =
                captured(e, &format!("http.client_hints.{}", hint.name), &hint.value)
            {
                values.push((hint.name, value));
            } else {
                complete = false;
            }
        }
        if complete {
            put(&mut e.fields, "http.client_hints", values);
        }
    }
    if p.http2().is_none() {
        e.origins.entry("http2.settings".into()).or_insert_with(|| {
            FieldOrigin::NotCaptured("HTTP/2 was not measured for this exact profile".into())
        });
    }
    super::typed_fields::inventory(e, p, m)?;
    Ok(())
}
