//! One-way data adapter; output is a backend recipe, never a new measured profile.
use crate::{Browser, Captured, Ech, Order, ParameterValue, Profile, QuicTransport};
use serde::Serialize;

/// Explicit backend choices that are not inferred from a browser capture.
#[derive(Clone, Debug)]
pub struct EndpointChoices {
    /// Backend Initial datagram size (1200..=1472).
    pub initial_mtu: u16,
    /// Backend initial RTT in milliseconds (1..=1000).
    pub initial_rtt_ms: u64,
    /// Backend destination CID length (8..=20).
    pub initial_destination_connection_id_length: u8,
    /// Complete backend policy. Measured integer limits must agree with the profile.
    pub transport: QuicTransport,
}
/// Conversion result with mandatory disclosure of backend and policy differences.
#[derive(Clone, Debug)]
pub struct Recipe {
    /// TOML accepted by the companion crate's schema-v1 parser when supported.
    pub toml: String,
    /// Differences that prohibit claiming wire equivalence.
    pub limitations: Vec<String>,
}
#[derive(Serialize)]
struct Document<'a> {
    schema: u32,
    measured_chrome: String,
    measured_on: &'a str,
    quic: Tls<'a>,
    tls: Opaque,
}
#[derive(Serialize)]
struct Tls<'a> {
    grease: bool,
    permute_extensions: bool,
    ech_grease: bool,
    ocsp_stapling: bool,
    signed_cert_timestamps: bool,
    alps_new_codepoint: bool,
    tls13_ciphers: Vec<&'static str>,
    groups: Vec<&'static str>,
    signature_algorithms: &'a [u16],
    cert_compression: Vec<&'static str>,
    alpn: &'a [String],
    transport: Transport<'a>,
}
#[derive(Serialize)]
struct Transport<'a> {
    initial_mtu: u16,
    initial_rtt_ms: u64,
    initial_destination_connection_id_length: u8,
    #[serde(flatten)]
    policy: &'a QuicTransport,
}
#[derive(Serialize)]
struct Opaque {
    opaque_extensions: Vec<Extension>,
}
#[derive(Serialize)]
struct Extension {
    id: u16,
    body: Vec<u8>,
}

/// Translate a measured Chrome QUIC snapshot and explicit backend policy.
///
/// Unsupported TLS recipes and contradictory measured transport limits fail.
/// Successful conversion qualifies data syntax only, not backend algorithms,
/// browser equivalence, endpoint choices or unmeasured policy fields.
pub fn to_recipe(profile: &Profile, choices: &EndpointChoices) -> Result<Recipe, String> {
    if profile.id().browser != Browser::Chrome || profile.data().schema != 2 {
        return Err("companion backend adapter supports measured Chrome recipes only".into());
    }
    if !(1200..=1472).contains(&choices.initial_mtu)
        || !(1..=1000).contains(&choices.initial_rtt_ms)
        || !(8..=20).contains(&choices.initial_destination_connection_id_length)
        || !choices.transport.has_complete_recipe()
    {
        return Err("invalid or incomplete explicit endpoint policy".into());
    }
    crate::validate_transport_recipe(&choices.transport)?;
    let q = profile.quic().ok_or("QUIC not captured")?;
    let h = &q.tls;
    if h.supported_versions != [0x0304]
        || !matches!(h.extension_order, Order::Permuted)
        || h.alpn != ["h3"]
        || !matches!(h.ech, Ech::Grease | Ech::Disabled)
    {
        return Err("unsupported companion TLS shape".into());
    }
    let t = &choices.transport;
    if t.max_datagram_frame_size != Some(65536)
        || t.source_connection_id_length != Some(0)
        || t.grease_quic_bit != Some(false)
        || t.retain_active_connection_id_limit != Some(false)
        || t.retain_min_ack_delay != Some(false)
        || t.retain_google_initial_rtt != Some(true)
        || t.max_ack_delay_present != Some(false)
        || t.max_ack_delay_ms.is_some()
        || t.google_connection_options.as_deref() != Some("ORIGNOIP")
        || h.certificate_compression != [2]
        || h.signature_algorithms
            .iter()
            .any(|n| ![1027, 2052, 1025, 1283, 2053, 1281, 2054, 1537, 513].contains(n))
    {
        return Err("policy or TLS setting unsupported by companion backend".into());
    }

    for (id, expected) in [
        (1, t.max_idle_timeout_ms),
        (4, t.initial_max_data),
        (5, t.initial_max_stream_data),
        (6, t.initial_max_stream_data),
        (7, t.initial_max_stream_data),
        (8, t.initial_max_streams_bidi),
        (9, t.initial_max_streams_uni),
        (32, t.max_datagram_frame_size),
    ] {
        let actual = q.transport_parameters.iter().find(|p| p.id == id);
        if !matches!(actual.map(|p| &p.value), Some(ParameterValue::Integer(v)) if Some(*v) == expected)
        {
            return Err(format!(
                "policy contradicts or lacks measured parameter {id}"
            ));
        }
    }
    let mut opaque_extensions = Vec::new();
    for e in &h.extensions {
        if ![
            0, 5, 10, 13, 16, 18, 27, 43, 45, 51, 57, 17513, 17613, 65037,
        ]
        .contains(&e.id)
        {
            if ![0x12e0, 0xca34].contains(&e.id) {
                return Err("opaque extension unsupported by companion backend".into());
            }
            let Captured::Observed(body) = &e.body else {
                return Err("opaque TLS extension is not measured".into());
            };
            opaque_extensions.push(Extension {
                id: e.id,
                body: body.clone(),
            });
        }
    }
    let has = |id| h.extensions.iter().any(|e| e.id == id);
    let ciphers = h
        .cipher_suites
        .iter()
        .map(|id| match id {
            0x1301 => Ok("TLS_AES_128_GCM_SHA256"),
            0x1302 => Ok("TLS_AES_256_GCM_SHA384"),
            0x1303 => Ok("TLS_CHACHA20_POLY1305_SHA256"),
            _ => Err("unsupported TLS cipher"),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let groups = h
        .groups
        .iter()
        .map(|id| match id {
            4588 => Ok("X25519MLKEM768"),
            29 => Ok("X25519"),
            23 => Ok("P-256"),
            24 => Ok("P-384"),
            _ => Err("unsupported TLS group"),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let compression = h
        .certificate_compression
        .iter()
        .map(|id| match id {
            2 => Ok("brotli"),
            _ => Err("unsupported certificate compression"),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let document = Document {
        schema: 1,
        measured_chrome: profile.id().version.to_string(),
        measured_on: &profile.provenance().measured_on,
        tls: Opaque { opaque_extensions },
        quic: Tls {
            grease: h.grease.cipher,
            permute_extensions: true,
            ech_grease: matches!(h.ech, Ech::Grease),
            ocsp_stapling: has(5),
            signed_cert_timestamps: has(18),
            alps_new_codepoint: has(17613),
            tls13_ciphers: ciphers,
            groups,
            signature_algorithms: &h.signature_algorithms,
            cert_compression: compression,
            alpn: &h.alpn,
            transport: Transport {
                initial_mtu: choices.initial_mtu,
                initial_rtt_ms: choices.initial_rtt_ms,
                initial_destination_connection_id_length: choices
                    .initial_destination_connection_id_length,
                policy: t,
            },
        },
    };
    Ok(Recipe {toml:toml::to_string(&document).map_err(|_| "recipe serialization failed")?,
        limitations:vec![
            "Endpoint choices and non-limit transport policy are caller-supplied, not measurements".into(),
            "Companion backend controls TP membership/order, max UDP size, CID, version information and timers".into(),
            "TLS extension placement, key shares and packet framing require separate backend qualification".into(),
            "No HTTP/3, request header, distribution or wire-equivalence claim".into(),
        ]})
}
