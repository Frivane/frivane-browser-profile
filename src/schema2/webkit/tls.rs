use super::*;

pub const TRIPLE_DES_SUITES: [(&str, u16); 3] = [
    ("ECDHE-ECDSA-DES-CBC3-SHA", 0xc008),
    ("ECDHE-RSA-DES-CBC3-SHA", 0xc012),
    ("DES-CBC3-SHA", 0x000a),
];

/// RFC 8701 GREASE value (`0x?a?a` with equal bytes).
pub fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

/// AWS-LC 0.44 writes at most two key shares (`ssl_setup_key_shares`).
const MAX_KEY_SHARES: usize = 2;

pub(crate) fn validate(hello: &TlsHello, transport: Transport) -> Result<(), ProfileError> {
    require(
        matches!(hello.extension_order, ExtensionOrder::StackDefault),
        "Safari keeps the AWS-LC built-in extension order",
    )?;
    require(
        matches!(hello.ech_grease, EchGreasePlan::Off),
        "Safari sends no ECH GREASE",
    )?;
    require(hello.alps.is_none(), "Safari sends no ALPS")?;
    require(!hello.session_ticket, "Safari sends no session ticket")?;
    require(
        hello.record_size_limit.is_none() && hello.delegated_credentials.is_empty(),
        "Safari sends no record_size_limit or delegated_credentials",
    )?;
    require(
        hello.opaque_extensions.is_empty() && hello.advertise_only_groups.is_empty(),
        "Safari has no opaque extensions or advertise-only groups",
    )?;
    require(
        hello.x25519_shared_with_hybrid == Some(false),
        "Apple uses separate X25519 keys (26 of 26 hellos)",
    )?;
    require(
        hello.ocsp_stapling && hello.signed_cert_timestamps,
        "Safari asks for OCSP stapling and SCT",
    )?;
    require(
        matches!(hello.cert_compression.as_slice(), [CertCompression::Zlib]),
        "Safari offers zlib certificate compression only",
    )?;
    validate_grease(hello)?;
    validate_key_shares(hello)?;
    validate_ciphers(hello, transport)?;
    validate_signatures(hello)?;
    let alpn: &[&str] = match transport {
        Transport::Tcp => &["h2", "http/1.1"],
        Transport::Quic => &["h3"],
    };
    require(
        hello
            .alpn
            .iter()
            .map(String::as_str)
            .eq(alpn.iter().copied()),
        "ALPN is h2, http/1.1 on TCP and h3 on QUIC",
    )
}

fn validate_grease(hello: &TlsHello) -> Result<(), ProfileError> {
    let g = &hello.grease;
    require(
        g.cipher && g.group && g.version && g.key_share && g.extensions == 2,
        "Safari GREASE: cipher, group, version, key_share and two extensions",
    )?;
    require(!g.signature_algorithm, "Safari sends no signature GREASE")?;
    require(
        !g.quic_transport_param,
        "Safari sends no GREASE transport parameter",
    )
}

fn validate_key_shares(hello: &TlsHello) -> Result<(), ProfileError> {
    require(
        !hello.key_shares.is_empty() && hello.key_shares.len() <= MAX_KEY_SHARES,
        "one or two key shares",
    )?;
    require(
        hello
            .key_shares
            .iter()
            .all(|share| hello.groups.contains(share)),
        "key shares are supported groups",
    )
}

fn is_triple_des(name: &str) -> bool {
    TRIPLE_DES_SUITES.iter().any(|(known, _)| *known == name)
}

fn validate_ciphers(hello: &TlsHello, transport: Transport) -> Result<(), ProfileError> {
    if transport == Transport::Quic {
        return require(
            hello.tls12_ciphers.is_empty(),
            "QUIC carries TLS 1.3 suites only",
        );
    }
    let mut advertise_only_seen = false;
    for (at, entry) in hello.tls12_ciphers.iter().enumerate() {
        let advertise_only = matches!(entry.support, CipherSupport::AdvertiseOnly);
        require(
            advertise_only == is_triple_des(&entry.name),
            "3DES suites are advertise-only and nothing else is",
        )?;
        require(
            advertise_only || !advertise_only_seen,
            "advertise-only suites follow every negotiable suite",
        )?;
        advertise_only_seen |= advertise_only;
        require(
            !hello.tls12_ciphers[..at]
                .iter()
                .any(|e| e.name == entry.name),
            "TLS 1.2 suite repeated",
        )?;
    }
    Ok(())
}

fn validate_signatures(hello: &TlsHello) -> Result<(), ProfileError> {
    let verify = &hello.signature_algorithms;
    require(
        !verify.iter().any(|alg| is_grease(*alg)),
        "GREASE is a flag, not a list entry",
    )?;
    let Some(wire) = &hello.signature_algorithms_wire else {
        return Ok(());
    };
    let mut unique: Vec<u16> = Vec::with_capacity(wire.len());
    for alg in wire {
        require(!is_grease(*alg), "GREASE is a flag, not a list entry")?;
        if !unique.contains(alg) {
            unique.push(*alg);
        }
    }
    require(
        &unique == verify,
        "the wire signature list is the verify list plus repeats in place",
    )
}
