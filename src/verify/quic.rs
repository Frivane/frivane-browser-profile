//! RFC 9001/9369 and IETF draft-27/29 Initial authentication and CRYPTO reassembly.
//! Initial protection is public, not peer authentication. No handshake/application
//! secrets or live endpoints are accessed.
use crate::verify::Result;
use aes::{
    cipher::{BlockEncrypt, KeyInit},
    Aes128,
};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes128Gcm, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::BTreeMap;

/// Decode one RFC 9000 variable-length integer, with checked bounds.
pub fn varint(bytes: &[u8], pos: &mut usize) -> Result<u64> {
    let first = *bytes.get(*pos).ok_or("truncated QUIC integer")?;
    let len = 1usize << (first >> 6);
    let raw = bytes
        .get(*pos..*pos + len)
        .ok_or("truncated QUIC integer")?;
    let mut value = u64::from(first & 63);
    for b in &raw[1..] {
        value = (value << 8) | u64::from(*b);
    }
    *pos += len;
    Ok(value)
}
/// QUIC reserved transport-parameter arithmetic (31*N+27).
pub fn is_reserved_parameter(id: u64) -> bool {
    id >= 27 && (id - 27).is_multiple_of(31)
}
/// Reserved/GREASE parameter except the known historical min_ack_delay codepoint.
/// Firefox's measured 0xff02de1a collides with the reserved arithmetic; retain its
/// value instead of silently dropping it. Observations disclose that collision.
pub fn is_grease_parameter(id: u64) -> bool {
    id != 0xff02de1a && is_reserved_parameter(id)
}
/// Ordered raw transport parameters. Duplicates and truncated values are errors.
pub fn transport_parameters(bytes: &[u8]) -> Result<Vec<(u64, Vec<u8>)>> {
    if bytes.len() > 65535 {
        return Err("transport parameters exceed limit".into());
    }
    let mut pos = 0;
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    while pos < bytes.len() {
        let id = varint(bytes, &mut pos)?;
        let len = varint(bytes, &mut pos)?;
        let len = usize::try_from(len).map_err(|_| "transport length overflow")?;
        if !seen.insert(id) {
            return Err("duplicate transport parameter".into());
        }
        let body = bytes
            .get(pos..pos.checked_add(len).ok_or("transport length overflow")?)
            .ok_or("truncated transport parameter")?;
        out.push((id, body.to_vec()));
        pos += len;
    }
    Ok(out)
}
/// Reassemble one directional client flow, including retransmissions/out-of-order
/// CRYPTO fragments. Reject conflicting overlaps, gaps and mixed connection IDs.
pub fn client_crypto(datagrams: &[Vec<u8>]) -> Result<Vec<u8>> {
    if datagrams
        .iter()
        .try_fold(0usize, |n, d| n.checked_add(d.len()))
        .is_none_or(|n| n > crate::verify::MAX_INPUT)
    {
        return Err("QUIC flow exceeds input limit".into());
    }
    let mut fragments = BTreeMap::new();
    let mut connection: Option<(u32, Vec<u8>)> = None;
    let mut largest = None;
    let mut client_scid = Vec::new();
    let mut pending_retry = None;
    let mut before_retry = None;
    let mut retried = false;
    for datagram in datagrams {
        let mut pos = 0;
        while pos < datagram.len() {
            let bytes = &datagram[pos..];
            if bytes.first().is_none_or(|b| b & 0x80 == 0) {
                break;
            }
            if bytes[0] & 0x40 == 0 {
                return Err("QUIC fixed bit absent".into());
            }
            let mut p = 5;
            let version = u32::from_be_bytes(
                bytes
                    .get(1..5)
                    .ok_or("truncated QUIC header")?
                    .try_into()
                    .expect("four bytes"),
            );
            let initial = match version {
                1 | 0xff00001b | 0xff00001d => 0,
                0x6b3343cf => 1,
                _ => return Err("unsupported QUIC version".into()),
            };
            let dcid = cid(bytes, &mut p)?;
            let scid = cid(bytes, &mut p)?;
            let kind = (bytes[0] >> 4) & 3;
            let retry = if version == 0x6b3343cf { 0 } else { 3 };
            if kind == retry {
                let (old_version, original) =
                    connection.as_ref().ok_or("Retry before client Initial")?;
                if *old_version != version {
                    return Err("Retry version mismatch".into());
                }
                if retried {
                    return Err("multiple Retry packets".into());
                }
                let checked = crate::verify::retry::validate(bytes, original, &client_scid)?;
                before_retry = complete_crypto(&fragments).ok();
                retried = true;
                fragments.clear();
                largest = None;
                connection = None;
                // The validated Retry binds the next Initial's DCID and token.
                pending_retry = Some(checked);
                break;
            }
            let mut token = &[][..];
            if kind == initial {
                let n = usize::try_from(varint(bytes, &mut p)?).map_err(|_| "token overflow")?;
                token = bytes
                    .get(p..p.checked_add(n).ok_or("token overflow")?)
                    .ok_or("truncated token")?;
                p = p
                    .checked_add(n)
                    .filter(|p| *p <= bytes.len())
                    .ok_or("truncated token")?;
            }
            let n =
                usize::try_from(varint(bytes, &mut p)?).map_err(|_| "packet length overflow")?;
            let end = p
                .checked_add(n)
                .filter(|end| *end <= bytes.len())
                .ok_or("truncated QUIC packet")?;
            if kind == initial {
                if let Some((expected, expected_token)) = &pending_retry {
                    if dcid != expected || token != expected_token {
                        return Err("post-Retry DCID/token mismatch".into());
                    }
                }
                if let Some(previous) = &connection {
                    if previous != &(version, dcid.to_vec()) {
                        return Err("mixed QUIC connections".into());
                    }
                } else {
                    connection = Some((version, dcid.to_vec()));
                    client_scid = scid.to_vec();
                }
                let (pn, plain, _) = open(&bytes[..end], p, version, dcid, largest)?;
                largest = Some(largest.map_or(pn, |last: u64| last.max(pn)));
                crypto_frames(&plain, &mut fragments)?;
            }
            pos += end;
        }
    }
    let result = complete_crypto(&fragments)?;
    if before_retry.is_some_and(|hello| hello != result) {
        return Err("ClientHello changed across Retry".into());
    }
    Ok(result)
}
fn complete_crypto(fragments: &BTreeMap<usize, u8>) -> Result<Vec<u8>> {
    if fragments.is_empty() {
        return Err("no authenticated client CRYPTO".into());
    }
    let last = *fragments.last_key_value().expect("nonempty").0;
    if last > 65539 || fragments.len() != last + 1 {
        return Err("CRYPTO gap or excessive length".into());
    }
    let all: Vec<u8> = fragments.values().copied().collect();
    if all.len() < 4 || all[0] != 1 {
        return Err("CRYPTO does not start with ClientHello".into());
    }
    let n = ((all[1] as usize) << 16) | ((all[2] as usize) << 8) | all[3] as usize;
    if all.len() < n + 4 {
        return Err("incomplete QUIC ClientHello".into());
    }
    Ok(all[..n + 4].to_vec())
}
pub(crate) fn cid<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let n = *bytes.get(*pos).ok_or("truncated connection ID")? as usize;
    *pos += 1;
    if n > 20 {
        return Err("connection ID exceeds limit".into());
    }
    let out = bytes.get(*pos..*pos + n).ok_or("truncated connection ID")?;
    *pos += n;
    Ok(out)
}
fn expand(secret: &[u8], label: &str, len: usize) -> Result<Vec<u8>> {
    let label = format!("tls13 {label}");
    let mut info = (len as u16).to_be_bytes().to_vec();
    info.push(label.len() as u8);
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    let mut out = vec![0; len];
    Hkdf::<Sha256>::from_prk(secret)
        .map_err(|_| "HKDF secret")?
        .expand(&info, &mut out)
        .map_err(|_| "HKDF expand")?;
    Ok(out)
}
pub(crate) fn open(
    bytes: &[u8],
    pn_offset: usize,
    version: u32,
    dcid: &[u8],
    largest: Option<u64>,
) -> Result<(u64, Vec<u8>, usize)> {
    // draft-ietf-quic-tls-27/29 section 5.2. Unknown versions cannot select v2 keys.
    let (salt, prefix) = match version {
        1 => ("38762cf7f55934b34d179ae6a4c80cadccbb7f0a", "quic"),
        0xff00001b => ("c3eef712c72ebb5a11a7d2432bb46365bef9f502", "quic"),
        0xff00001d => ("afbfec289993d24c9e9786f19c6111e04390a899", "quic"),
        0x6b3343cf => ("0dede3def700a6db819381be6e269dcbf9bd2ed9", "quicv2"),
        _ => return Err("unsupported Initial key version".into()),
    };
    let salt = hex::decode(salt).expect("salt");
    let (secret, _) = Hkdf::<Sha256>::extract(Some(&salt), dcid);
    let client = expand(&secret, "client in", 32)?;
    let hp = expand(&client, &format!("{prefix} hp"), 16)?;
    let key = expand(&client, &format!("{prefix} key"), 16)?;
    let mut iv = expand(&client, &format!("{prefix} iv"), 12)?;
    let cipher = Aes128::new_from_slice(&hp).map_err(|_| "HP key")?;
    let mut mask = aes::Block::default();
    mask.copy_from_slice(
        bytes
            .get(pn_offset + 4..pn_offset + 20)
            .ok_or("short HP sample")?,
    );
    cipher.encrypt_block(&mut mask);
    let first = bytes[0] ^ (mask[0] & 15);
    if first & 12 != 0 {
        return Err("invalid Initial reserved bits".into());
    }
    let len = usize::from(first & 3) + 1;
    let mut header = bytes
        .get(..pn_offset + len)
        .ok_or("truncated packet number")?
        .to_vec();
    header[0] = first;
    let mut truncated = 0u64;
    for i in 0..len {
        header[pn_offset + i] ^= mask[i + 1];
        truncated = (truncated << 8) | u64::from(header[pn_offset + i]);
    }
    let expected = largest.map_or(0, |pn| pn + 1);
    let window = 1u64 << (len * 8);
    let half = window / 2;
    let mut pn = (expected & !(window - 1)) | truncated;
    if pn + half <= expected && pn + window < (1u64 << 62) {
        pn += window;
    } else if pn > expected + half && pn >= window {
        pn -= window;
    }
    for (a, b) in iv[4..].iter_mut().zip(pn.to_be_bytes()) {
        *a ^= b;
    }
    let cipher = Aes128Gcm::new_from_slice(&key).map_err(|_| "Initial key")?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &bytes[pn_offset + len..],
                aad: &header,
            },
        )
        .map_err(|_| "Initial authentication failed")?;
    Ok((pn, plain, len))
}
fn crypto_frames(bytes: &[u8], out: &mut BTreeMap<usize, u8>) -> Result<()> {
    let mut pos = 0;
    while pos < bytes.len() {
        match varint(bytes, &mut pos)? {
            0 | 1 => {}
            2 | 3 => {
                let ecn = bytes[pos - 1] == 3;
                let _largest = varint(bytes, &mut pos)?;
                let _delay = varint(bytes, &mut pos)?;
                let count = varint(bytes, &mut pos)?;
                let _first = varint(bytes, &mut pos)?;
                if count > 4096 {
                    return Err("excessive ACK ranges".into());
                }
                for _ in 0..count {
                    varint(bytes, &mut pos)?;
                    varint(bytes, &mut pos)?;
                }
                if ecn {
                    for _ in 0..3 {
                        varint(bytes, &mut pos)?;
                    }
                }
            }
            6 => {
                let offset = varint(bytes, &mut pos)?;
                let len = varint(bytes, &mut pos)?;
                if offset + len > 65539 {
                    return Err("CRYPTO exceeds limit".into());
                }
                let (offset, len) = (offset as usize, len as usize);
                let data = bytes.get(pos..pos + len).ok_or("truncated CRYPTO")?;
                pos += len;
                for (i, byte) in data.iter().enumerate() {
                    if out
                        .insert(offset + i, *byte)
                        .is_some_and(|old| old != *byte)
                    {
                        return Err("conflicting CRYPTO overlap".into());
                    }
                }
            }
            0x1c => {
                varint(bytes, &mut pos)?;
                varint(bytes, &mut pos)?;
                let n = varint(bytes, &mut pos)?;
                pos = pos
                    .checked_add(n as usize)
                    .filter(|v| *v <= bytes.len())
                    .ok_or("truncated close frame")?;
            }
            _ => return Err("unsupported frame at Initial encryption level".into()),
        }
    }
    Ok(())
}
