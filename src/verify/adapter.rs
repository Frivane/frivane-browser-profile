//! Bridge from validated measured profiles into explicit field claims.
use crate::verify::{model::put, Expectation, Result, Rule};
/// Convert measured typed profiles into verification expectations.
pub mod typed;
mod typed_fields;
mod typed_v2;
fn transport(e: &mut Expectation, t: &crate::QuicTransport) {
    let f = &mut e.fields;
    for (id, value) in [
        (1, t.max_idle_timeout_ms),
        (4, t.initial_max_data),
        (5, t.initial_max_stream_data),
        (6, t.initial_max_stream_data),
        (7, t.initial_max_stream_data),
        (8, t.initial_max_streams_bidi),
        (9, t.initial_max_streams_uni),
        (11, t.max_ack_delay_ms),
        (32, t.max_datagram_frame_size),
    ] {
        if let Some(value) = value {
            put(f, format!("quic.transport.{id:04x}"), value);
        }
    }
    for (id, present) in [
        (14u64, t.retain_active_connection_id_limit),
        (0xff02de1a, t.retain_min_ack_delay),
        (0x3127, t.retain_google_initial_rtt),
        (11, t.max_ack_delay_present),
        (0x11, t.version_information),
    ] {
        if let Some(present) = present {
            put(f, format!("quic.transport.has.{id:04x}"), present);
        }
    }
    if let Some(n) = t.source_connection_id_length {
        put(f, "quic.transport.000f", "00".repeat(n as usize));
        e.rules.insert(
            "quic.transport.000f".into(),
            Rule::RandomBytes {
                min: n as usize,
                max: n as usize,
            },
        );
    }
    if let Some(options) = &t.google_connection_options {
        if !options.is_empty() {
            put(f, "quic.transport.3128", hex::encode(options));
        }
        put(f, "quic.transport.has.3128", !options.is_empty());
    }
    // The base API has no complete TP order, max_udp_payload_size, initial RTT
    // value, version sequence, CRYPTO segmentation or header values for JA4H.
}

fn header_hash(e: &mut Expectation, order: &[String]) -> Result<()> {
    let headers = order
        .iter()
        .map(|name| (name.clone(), String::new()))
        .collect::<Vec<_>>();
    let token =
        crate::fingerprint::http::ja4h("GET", "2", &headers).ok_or("invalid header names")?;
    // JA4H_b depends only on ordinary header names, not method or values.
    put(
        &mut e.fields,
        "http.ja4h_b",
        token.split('_').nth(1).expect("JA4H component"),
    );
    Ok(())
}
