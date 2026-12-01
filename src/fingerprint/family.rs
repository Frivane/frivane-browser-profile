//! Chrome-family ClientHello identity.
//!
//! A raw ClientHello hash changes on every connection: random, session id,
//! key-share bytes, GREASE values, and, since Chrome 110, extension order.
//! Two connections from the same Chrome build must therefore compare equal
//! after JA4 (sorted non-GREASE extensions) and the stable fields below.
//! Key material, GREASE, and extension order are not identity.

use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Transport carrying the ClientHello.
pub enum Transport {
    /// TLS over TCP.
    Tcp,
    /// TLS handshake transported by QUIC.
    Quic,
}

/// Fields that stay put across two connections of one Chrome build.
/// Cipher suites and extension types are sorted sets with GREASE removed.
/// Groups, signature algorithms, and key-share groups keep their non-GREASE
/// wire order. ECH keeps suite and encoding length, not the random payload.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientHelloFamily {
    /// JA4 token computed from the normalized fields.
    pub ja4: String,
    /// Legacy TLS version code point.
    pub legacy_version: u16,
    /// Non-GREASE supported TLS versions.
    pub supported_versions: Vec<u16>,
    /// Cipher suite code points.
    pub cipher_suites: Vec<u16>,
    /// Sorted non-GREASE extension types.
    pub extensions: Vec<u16>,
    /// Supported group code points in wire order.
    pub supported_groups: Vec<u16>,
    /// Signature scheme code points in offer order.
    pub signature_algorithms: Vec<u16>,
    /// ALPN protocols in offer order.
    pub alpn: Vec<String>,
    /// Non-GREASE key share groups in wire order.
    pub key_share_groups: Vec<u16>,
    /// ECH form: absent, outer, or inner.
    pub ech_kind: String,
    /// ECH HPKE KDF, or zero when absent.
    pub ech_kdf: u16,
    /// ECH HPKE AEAD, or zero when absent.
    pub ech_aead: u16,
    /// ECH encapsulated key length in bytes.
    pub ech_enc_len: u16,
    /// Certificate compression code points.
    pub compress_certificate: Vec<u16>,
    /// ALPS protocol names.
    pub application_settings: Vec<String>,
    /// Non-GREASE PSK exchange modes.
    pub psk_modes: Vec<u8>,
    /// Record size limit, or zero when absent.
    pub record_size_limit: u16,
    /// Whether a nonempty host_name entry is present.
    pub sni_present: bool,
}

const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_ALPN: u16 = 16;
const EXT_COMPRESS_CERTIFICATE: u16 = 27;
const EXT_RECORD_SIZE_LIMIT: u16 = 28;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_PSK_MODES: u16 = 45;
const EXT_KEY_SHARE: u16 = 51;
const EXT_APPLICATION_SETTINGS: u16 = 17513;
const EXT_APPLICATION_SETTINGS_NEW: u16 = 17613;
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 65037;

impl ClientHelloFamily {
    /// Construct an empty observation with the unobserved sentinel.
    pub fn unobserved() -> Self {
        Self {
            ja4: "unobserved".into(),
            legacy_version: 0,
            supported_versions: Vec::new(),
            cipher_suites: Vec::new(),
            extensions: Vec::new(),
            supported_groups: Vec::new(),
            signature_algorithms: Vec::new(),
            alpn: Vec::new(),
            key_share_groups: Vec::new(),
            ech_kind: "absent".into(),
            ech_kdf: 0,
            ech_aead: 0,
            ech_enc_len: 0,
            compress_certificate: Vec::new(),
            application_settings: Vec::new(),
            psk_modes: Vec::new(),
            record_size_limit: 0,
            sni_present: false,
        }
    }

    /// Recompute JA4 from these components. Validate constructed components first.
    pub fn recompute_ja4(&self, transport: Transport) -> String {
        let mut ciphers = self.cipher_suites.clone();
        ciphers.sort_unstable();
        let version = self
            .supported_versions
            .iter()
            .copied()
            .max()
            .unwrap_or(self.legacy_version);
        ja4(
            transport,
            version,
            self.sni_present,
            &ciphers,
            &self.extensions,
            &self.signature_algorithms,
            self.alpn.first().map(String::as_str),
        )
    }

    /// Check observation sizes, protocol names and absence of GREASE.
    pub fn bounded(&self) -> bool {
        ja4_token(&self.ja4)
            && matches!(self.ech_kind.as_str(), "absent" | "outer" | "inner")
            && list_ok(&self.supported_versions, 8)
            && list_ok(&self.cipher_suites, 64)
            && list_ok(&self.extensions, 64)
            && list_ok(&self.supported_groups, 32)
            && list_ok(&self.signature_algorithms, 32)
            && list_ok(&self.key_share_groups, 8)
            && list_ok(&self.compress_certificate, 8)
            && self.alpn.len() <= 8
            && self.alpn.iter().all(|name| protocol_name(name))
            && self.application_settings.len() <= 8
            && self
                .application_settings
                .iter()
                .all(|name| protocol_name(name))
            && self.psk_modes.len() <= 8
            && self.supported_versions.iter().all(|v| !grease16(*v))
            && self.cipher_suites.iter().all(|v| !grease16(*v))
            && self.extensions.iter().all(|v| !grease16(*v))
            && self.supported_groups.iter().all(|v| !grease16(*v))
            && self.signature_algorithms.iter().all(|v| !grease16(*v))
            && self.key_share_groups.iter().all(|v| !grease16(*v))
            && self.psk_modes.iter().all(|v| !grease8(*v))
    }

    /// Names of stable fields that differ. Empty means the two hellos are one
    /// Chrome family, even when the raw bytes differ.
    pub fn diff(&self, other: &Self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.ja4 != other.ja4 {
            names.push("ja4");
        }
        if self.legacy_version != other.legacy_version {
            names.push("legacy_version");
        }
        if self.supported_versions != other.supported_versions {
            names.push("supported_versions");
        }
        if self.cipher_suites != other.cipher_suites {
            names.push("cipher_suites");
        }
        if self.extensions != other.extensions {
            names.push("extensions");
        }
        if self.supported_groups != other.supported_groups {
            names.push("supported_groups");
        }
        if self.signature_algorithms != other.signature_algorithms {
            names.push("signature_algorithms");
        }
        if self.alpn != other.alpn {
            names.push("alpn");
        }
        if self.key_share_groups != other.key_share_groups {
            names.push("key_share_groups");
        }
        if self.ech_kind != other.ech_kind
            || self.ech_kdf != other.ech_kdf
            || self.ech_aead != other.ech_aead
            || self.ech_enc_len != other.ech_enc_len
        {
            names.push("ech");
        }
        if self.compress_certificate != other.compress_certificate {
            names.push("compress_certificate");
        }
        if self.application_settings != other.application_settings {
            names.push("application_settings");
        }
        if self.psk_modes != other.psk_modes {
            names.push("psk_modes");
        }
        if self.record_size_limit != other.record_size_limit {
            names.push("record_size_limit");
        }
        if self.sni_present != other.sni_present {
            names.push("sni");
        }
        names
    }

    /// `buf` is a handshake ClientHello, or a TLS record that contains one.
    pub fn from_handshake(buf: &[u8], transport: Transport) -> Option<Self> {
        let message = handshake_message(buf)?;
        let raw = parse_message(message)?;
        let family = raw.family(transport)?;
        family.bounded().then_some(family)
    }
}

/// Return one exact extension body from a bounded ClientHello handshake.
/// A duplicate is ambiguous evidence and must not be selected by position.
pub fn unique_extension_body(buf: &[u8], kind: u16) -> Option<Vec<u8>> {
    let raw = parse_message(handshake_message(buf)?)?;
    let mut found = None;
    for (candidate, body) in raw.extensions {
        if candidate == kind && found.replace(body).is_some() {
            return None;
        }
    }
    found
}

fn list_ok(values: &[u16], max: usize) -> bool {
    values.len() <= max
}

fn protocol_name(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b' ')
}

fn ja4_token(value: &str) -> bool {
    value == "unobserved"
        || ((10..=80).contains(&value.len())
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
}

fn grease16(value: u16) -> bool {
    let [hi, lo] = value.to_be_bytes();
    hi == lo && hi & 0x0f == 0x0a
}

fn grease8(value: u8) -> bool {
    value & 0x0f == 0x0a
}

fn handshake_message(buf: &[u8]) -> Option<&[u8]> {
    if buf.len() >= 9 && buf[0] == 22 && buf[5] == 1 {
        let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        if buf.len() < 5 + len {
            return None;
        }
        return Some(&buf[5..5 + len]);
    }
    Some(buf)
}

struct RawHello {
    legacy_version: u16,
    cipher_suites: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl RawHello {
    fn family(self, transport: Transport) -> Option<ClientHelloFamily> {
        let mut ciphers: Vec<u16> = self
            .cipher_suites
            .into_iter()
            .filter(|value| !grease16(*value))
            .collect();
        ciphers.sort_unstable();
        let mut extensions: Vec<u16> = self
            .extensions
            .iter()
            .map(|(kind, _)| *kind)
            .filter(|kind| !grease16(*kind))
            .collect();
        extensions.sort_unstable();
        extensions.dedup();

        let body = |kind: u16| -> Option<&[u8]> {
            self.extensions
                .iter()
                .find(|(candidate, _)| *candidate == kind)
                .map(|(_, bytes)| bytes.as_slice())
        };
        let versions = match body(EXT_SUPPORTED_VERSIONS) {
            Some(bytes) => u16_list_u8(bytes)?
                .into_iter()
                .filter(|v| !grease16(*v))
                .collect(),
            None => Vec::new(),
        };
        let groups = match body(EXT_SUPPORTED_GROUPS) {
            Some(bytes) => u16_list_u16(bytes)?
                .into_iter()
                .filter(|v| !grease16(*v))
                .collect(),
            None => Vec::new(),
        };
        let signatures = match body(EXT_SIGNATURE_ALGORITHMS) {
            Some(bytes) => u16_list_u16(bytes)?
                .into_iter()
                .filter(|v| !grease16(*v))
                .collect(),
            None => Vec::new(),
        };
        let alpn = match body(EXT_ALPN) {
            Some(bytes) => protocol_list(bytes)?,
            None => Vec::new(),
        };
        let key_share_groups = match body(EXT_KEY_SHARE) {
            Some(bytes) => key_share_groups(bytes)?,
            None => Vec::new(),
        };
        let (ech_kind, ech_kdf, ech_aead, ech_enc_len) = match body(EXT_ENCRYPTED_CLIENT_HELLO) {
            Some(bytes) => ech(bytes)?,
            None => ("absent".into(), 0, 0, 0),
        };
        let compress_certificate = match body(EXT_COMPRESS_CERTIFICATE) {
            Some(bytes) => u16_list_u8(bytes)?,
            None => Vec::new(),
        };
        let mut application_settings = Vec::new();
        for kind in [EXT_APPLICATION_SETTINGS, EXT_APPLICATION_SETTINGS_NEW] {
            if let Some(bytes) = body(kind) {
                application_settings.extend(protocol_list(bytes)?);
            }
        }
        let psk_modes = match body(EXT_PSK_MODES) {
            Some(bytes) => psk_modes(bytes)?,
            None => Vec::new(),
        };
        let record_size_limit = match body(EXT_RECORD_SIZE_LIMIT) {
            Some(bytes) => record_size(bytes)?,
            None => 0,
        };
        let sni_present = match body(EXT_SERVER_NAME) {
            Some(bytes) => sni_present(bytes)?,
            None => false,
        };
        let max_version = versions
            .iter()
            .copied()
            .max()
            .unwrap_or(self.legacy_version);
        let ja4 = ja4(
            transport,
            max_version,
            sni_present,
            &ciphers,
            &extensions,
            &signatures,
            alpn.first().map(String::as_str),
        );
        Some(ClientHelloFamily {
            ja4,
            legacy_version: self.legacy_version,
            supported_versions: versions,
            cipher_suites: ciphers,
            extensions,
            supported_groups: groups,
            signature_algorithms: signatures,
            alpn,
            key_share_groups,
            ech_kind,
            ech_kdf,
            ech_aead,
            ech_enc_len,
            compress_certificate,
            application_settings,
            psk_modes,
            record_size_limit,
            sni_present,
        })
    }
}

fn parse_message(message: &[u8]) -> Option<RawHello> {
    if message.len() < 4 || message[0] != 1 || message.len() > 16_384 {
        return None;
    }
    let len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    if message.len() < 4 + len {
        return None;
    }
    let body = &message[4..4 + len];
    if body.len() < 35 {
        return None;
    }
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    let mut offset = 34;
    let session = body[offset] as usize;
    offset = offset.checked_add(1 + session)?;
    if offset + 2 > body.len() {
        return None;
    }
    let cipher_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
    offset += 2;
    if cipher_len == 0 || !cipher_len.is_multiple_of(2) || offset + cipher_len > body.len() {
        return None;
    }
    let mut cipher_suites = Vec::with_capacity(cipher_len / 2);
    for pair in body[offset..offset + cipher_len].chunks_exact(2) {
        cipher_suites.push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    offset += cipher_len;
    if offset >= body.len() {
        return None;
    }
    let compression = body[offset] as usize;
    offset = offset.checked_add(1 + compression)?;
    if offset > body.len() {
        return None;
    }
    let mut extensions = Vec::new();
    if offset != body.len() {
        if offset + 2 > body.len() {
            return None;
        }
        let ext_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
        offset += 2;
        if offset + ext_len != body.len() {
            return None;
        }
        let end = offset + ext_len;
        while offset + 4 <= end {
            let kind = u16::from_be_bytes([body[offset], body[offset + 1]]);
            let len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
            offset += 4;
            if offset + len > end {
                return None;
            }
            extensions.push((kind, body[offset..offset + len].to_vec()));
            offset += len;
        }
        if offset != end {
            return None;
        }
    }
    Some(RawHello {
        legacy_version,
        cipher_suites,
        extensions,
    })
}

fn u16_list_u8(bytes: &[u8]) -> Option<Vec<u16>> {
    if bytes.is_empty() {
        return None;
    }
    let len = bytes[0] as usize;
    if bytes.len() != 1 + len || !len.is_multiple_of(2) {
        return None;
    }
    Some(pairs(&bytes[1..]))
}

fn u16_list_u16(bytes: &[u8]) -> Option<Vec<u16>> {
    if bytes.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if bytes.len() != 2 + len || !len.is_multiple_of(2) {
        return None;
    }
    Some(pairs(&bytes[2..]))
}

fn pairs(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks_exact(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect()
}

fn protocol_list(bytes: &[u8]) -> Option<Vec<String>> {
    if bytes.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if bytes.len() != 2 + len || len == 0 {
        return None;
    }
    let mut offset = 2;
    let end = 2 + len;
    let mut names = Vec::new();
    while offset < end {
        let name_len = bytes[offset] as usize;
        offset += 1;
        if name_len == 0 || offset + name_len > end {
            return None;
        }
        let name = std::str::from_utf8(&bytes[offset..offset + name_len]).ok()?;
        if !protocol_name(name) {
            return None;
        }
        names.push(name.to_string());
        offset += name_len;
    }
    Some(names)
}

fn key_share_groups(bytes: &[u8]) -> Option<Vec<u16>> {
    if bytes.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if bytes.len() != 2 + len {
        return None;
    }
    let mut offset = 2;
    let end = 2 + len;
    let mut groups = Vec::new();
    while offset < end {
        if offset + 4 > end {
            return None;
        }
        let group = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let key_len = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
        offset += 4;
        if key_len == 0 || offset + key_len > end {
            return None;
        }
        offset += key_len;
        if !grease16(group) {
            groups.push(group);
        }
    }
    Some(groups)
}

fn ech(bytes: &[u8]) -> Option<(String, u16, u16, u16)> {
    match bytes.first().copied()? {
        1 if bytes.len() == 1 => Some(("inner".into(), 0, 0, 0)),
        0 => {
            if bytes.len() < 8 {
                return None;
            }
            let kdf = u16::from_be_bytes([bytes[1], bytes[2]]);
            let aead = u16::from_be_bytes([bytes[3], bytes[4]]);
            let enc_len = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
            let payload_at = 8 + enc_len;
            if bytes.len() < payload_at + 2 {
                return None;
            }
            let payload_len =
                u16::from_be_bytes([bytes[payload_at], bytes[payload_at + 1]]) as usize;
            if payload_len == 0 || bytes.len() != payload_at + 2 + payload_len {
                return None;
            }
            Some(("outer".into(), kdf, aead, enc_len as u16))
        }
        _ => None,
    }
}

fn psk_modes(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.is_empty() {
        return None;
    }
    let len = bytes[0] as usize;
    if bytes.len() != 1 + len || len == 0 {
        return None;
    }
    Some(
        bytes[1..]
            .iter()
            .copied()
            .filter(|mode| !grease8(*mode))
            .collect(),
    )
}

fn record_size(bytes: &[u8]) -> Option<u16> {
    if bytes.len() != 2 {
        return None;
    }
    let value = u16::from_be_bytes([bytes[0], bytes[1]]);
    (value >= 64).then_some(value)
}

fn sni_present(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if bytes.len() != 2 + len {
        return None;
    }
    let mut offset = 2;
    let end = 2 + len;
    let mut present = false;
    while offset < end {
        if offset + 3 > end {
            return None;
        }
        let kind = bytes[offset];
        let name_len = u16::from_be_bytes([bytes[offset + 1], bytes[offset + 2]]) as usize;
        offset += 3;
        if offset + name_len > end {
            return None;
        }
        if kind == 0 && name_len > 0 {
            present = true;
        }
        offset += name_len;
    }
    Some(present)
}

fn ja4(
    transport: Transport,
    version: u16,
    sni: bool,
    ciphers: &[u16],
    extensions: &[u16],
    signatures: &[u16],
    alpn: Option<&str>,
) -> String {
    let letter = match transport {
        Transport::Tcp => 't',
        Transport::Quic => 'q',
    };
    let version = match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        _ => "00",
    };
    let alpn = match alpn.filter(|name| !name.is_empty()) {
        Some(name) => {
            let bytes = name.as_bytes();
            format!("{}{}", bytes[0] as char, bytes[bytes.len() - 1] as char)
        }
        None => "00".into(),
    };
    let a = format!(
        "{letter}{version}{}{:02}{:02}{alpn}",
        if sni { 'd' } else { 'i' },
        ciphers.len().min(99),
        extensions.len().min(99),
    );
    let mut hashed = extensions
        .iter()
        .copied()
        .filter(|kind| *kind != EXT_SERVER_NAME && *kind != EXT_ALPN)
        .collect::<Vec<_>>();
    hashed.sort_unstable();
    let signatures = hex_list(signatures);
    let extension_input = if signatures.is_empty() {
        hex_list(&hashed)
    } else {
        format!("{}_{signatures}", hex_list(&hashed))
    };
    format!(
        "{a}_{}_{}",
        truncated_sha256(&hex_list(ciphers)),
        truncated_sha256(&extension_input)
    )
}

fn hex_list(values: &[u16]) -> String {
    values
        .iter()
        .map(|value| format!("{value:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn truncated_sha256(input: &str) -> String {
    if input.is_empty() {
        return "000000000000".into();
    }
    Sha256::digest(input.as_bytes())
        .iter()
        .take(6)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
