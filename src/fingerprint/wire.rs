//! Strict ClientHello framing and ordered fields used by profile verification.
use crate::fingerprint::family::{ClientHelloFamily, Transport};
use serde::{Deserialize, Serialize};

/// A complete ClientHello, preserving offer order separately from JA4 sorting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireHello {
    /// Stable semantic fields, including JA4.
    pub family: ClientHelloFamily,
    /// Cipher suites in wire order; GREASE removed.
    pub cipher_order: Vec<u16>,
    /// Extension types in wire order; GREASE removed.
    pub extension_order: Vec<u16>,
    /// Number of GREASE cipher suites.
    pub grease_ciphers: usize,
    /// Number of GREASE extensions.
    pub grease_extensions: usize,
    /// GREASE cipher positions (zero based), independent of random code points.
    pub grease_cipher_positions: Vec<usize>,
    /// GREASE extension positions (zero based).
    pub grease_extension_positions: Vec<usize>,
    /// Exact non-GREASE extension bodies. Treat SNI and key material as sensitive.
    pub extensions: Vec<(u16, Vec<u8>)>,
    /// Session ID length, without its random bytes.
    pub session_id_length: usize,
    /// Compression methods in offer order.
    pub compression_methods: Vec<u8>,
}

/// RFC 8701 TLS GREASE code point (not every value ending in 0x?a?a).
pub fn is_grease(value: u16) -> bool {
    let [a, b] = value.to_be_bytes();
    a == b && a & 15 == 10
}

/// Parse exactly one complete handshake or TLS record; reject duplicates/trailing bytes.
pub fn client_hello(bytes: &[u8], transport: Transport) -> Option<WireHello> {
    let msg = if bytes.first() == Some(&22) {
        let n = u16::from_be_bytes(bytes.get(3..5)?.try_into().ok()?) as usize;
        if bytes.len() != n + 5 {
            return None;
        }
        &bytes[5..]
    } else {
        bytes
    };
    if msg.first() != Some(&1) || msg.len() < 4 {
        return None;
    }
    let n = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | msg[3] as usize;
    if msg.len() != n + 4 {
        return None;
    }
    let family = ClientHelloFamily::from_handshake(msg, transport)?;
    let body = &msg[4..];
    let sid = *body.get(34)? as usize;
    if sid > 32 {
        return None;
    }
    let mut pos = 35 + sid;
    let ciphers = take16(body, &mut pos)?;
    if ciphers.is_empty() || ciphers.len() % 2 != 0 {
        return None;
    }
    let ciphers: Vec<u16> = ciphers
        .chunks_exact(2)
        .map(|p| u16::from_be_bytes([p[0], p[1]]))
        .collect();
    let compression_len = *body.get(pos)? as usize;
    pos += 1;
    let compression_methods = body.get(pos..pos + compression_len)?.to_vec();
    if compression_methods.is_empty() {
        return None;
    }
    pos += compression_len;
    let raw = if pos == body.len() {
        &[][..]
    } else {
        take16(body, &mut pos)?
    };
    if pos != body.len() {
        return None;
    }
    let mut cursor = 0;
    let mut extensions = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut grease_extensions = 0;
    let mut grease_extension_positions = Vec::new();
    let mut index = 0;
    while cursor < raw.len() {
        let id = u16::from_be_bytes(raw.get(cursor..cursor + 2)?.try_into().ok()?);
        cursor += 2;
        let value = take16(raw, &mut cursor)?.to_vec();
        if !seen.insert(id) {
            return None;
        }
        if is_grease(id) {
            grease_extensions += 1;
            grease_extension_positions.push(index);
        } else {
            extensions.push((id, value));
        }
        index += 1;
    }
    if let Some(i) = extensions.iter().position(|(id, _)| *id == 41) {
        if i + 1 != extensions.len() {
            return None;
        }
    }
    Some(WireHello {
        family,
        cipher_order: ciphers.iter().copied().filter(|v| !is_grease(*v)).collect(),
        extension_order: extensions.iter().map(|(id, _)| *id).collect(),
        grease_ciphers: ciphers.iter().filter(|v| is_grease(**v)).count(),
        grease_cipher_positions: ciphers
            .iter()
            .enumerate()
            .filter(|(_, v)| is_grease(**v))
            .map(|(i, _)| i)
            .collect(),
        grease_extension_positions,
        grease_extensions,
        extensions,
        session_id_length: sid,
        compression_methods,
    })
}

fn take16<'a>(bytes: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let n = u16::from_be_bytes(bytes.get(*pos..*pos + 2)?.try_into().ok()?) as usize;
    *pos += 2;
    let out = bytes.get(*pos..*pos + n)?;
    *pos += n;
    Some(out)
}
