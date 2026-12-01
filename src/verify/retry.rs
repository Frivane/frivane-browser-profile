//! Public-key Retry integrity, bound to the original destination CID.
use crate::verify::Result;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes128Gcm, Nonce,
};
/// Test whether a datagram begins with a supported v1/v2 Retry header.
pub fn is_retry(bytes: &[u8]) -> bool {
    let Some(version) = bytes.get(1..5) else {
        return false;
    };
    bytes[0] & 0x80 != 0
        && match version {
            [0, 0, 0, 1] => bytes[0] >> 4 & 3 == 3,
            [0x6b, 0x33, 0x43, 0xcf] => bytes[0] >> 4 & 3 == 0,
            _ => false,
        }
}
/// Check the RFC 9001/9369 Retry integrity tag. Returns the server's new SCID
/// and token, which the next client Initial must echo. These public fixed keys
/// do not authenticate a peer and are never SSLKEYLOGFILE traffic secrets.
pub fn validate(
    bytes: &[u8],
    original_dcid: &[u8],
    client_scid: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    if !is_retry(bytes) || bytes[0] & 0x40 == 0 || original_dcid.len() > 20 {
        return Err("invalid Retry header".into());
    }
    let mut p = 5;
    let dcid = crate::verify::quic::cid(bytes, &mut p)?;
    let scid = crate::verify::quic::cid(bytes, &mut p)?;
    if dcid != client_scid {
        return Err("Retry destination CID mismatch".into());
    }
    let end = bytes
        .len()
        .checked_sub(16)
        .filter(|n| *n > p)
        .ok_or("Retry token/tag absent")?;
    let (key, iv) = if bytes[1..5] == [0, 0, 0, 1] {
        (
            "be0c690b9f66575a1d766b54e368c84e",
            "461599d35d632bf2239825bb",
        )
    } else {
        (
            "8fb4b01b56ac48e260fbcbcead7ccc92",
            "d86969bc2d7c6d9990efb04a",
        )
    };
    let key = hex::decode(key).map_err(|_| "Retry key")?;
    let iv = hex::decode(iv).map_err(|_| "Retry nonce")?;
    let mut aad = vec![original_dcid.len() as u8];
    aad.extend(original_dcid);
    aad.extend(&bytes[..end]);
    Aes128Gcm::new_from_slice(&key)
        .map_err(|_| "Retry key")?
        .decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &bytes[end..],
                aad: &aad,
            },
        )
        .map_err(|_| "Retry integrity failed")?;
    Ok((scid.to_vec(), bytes[p..end].to_vec()))
}
