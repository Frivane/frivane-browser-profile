//! Authenticate QUIC v1/v2 1-RTT packets and reassemble client streams.
use crate::verify::{
    h3::{Http3, Stream},
    quic::varint,
    secrets::{suites, KeyLog, Keys},
    Result, MAX_INPUT,
};
use std::collections::BTreeMap;
#[derive(Default)]
struct Assembly {
    bytes: BTreeMap<usize, u8>,
    end: Option<usize>,
}
fn number(bytes: &[u8], p: usize, keys: &Keys, largest: Option<u64>) -> Result<(u64, Vec<u8>, u8)> {
    let mask = keys.mask(
        bytes
            .get(p + 4..p + 20)
            .ok_or("short QUIC application sample")?,
    )?;
    let first = bytes[0] ^ (mask[0] & 31);
    if first & 0x58 != 0x40 {
        return Err("invalid QUIC short header bits".into());
    }
    if first & 4 != 0 {
        return Err("QUIC key update requires a new traffic secret".into());
    }
    let n = usize::from(first & 3) + 1;
    let mut header = bytes
        .get(..p + n)
        .ok_or("short QUIC packet number")?
        .to_vec();
    header[0] = first;
    let mut truncated = 0;
    for i in 0..n {
        header[p + i] ^= mask[i + 1];
        truncated = (truncated << 8) | u64::from(header[p + i]);
    }
    let expected = largest.map_or(0, |pn| pn + 1);
    let window = 1u64 << (8 * n);
    let mut pn = (expected & !(window - 1)) | truncated;
    if pn + window / 2 <= expected && pn + window < 1u64 << 62 {
        pn += window;
    } else if pn > expected + window / 2 && pn >= window {
        pn -= window;
    }
    Ok((pn, keys.open(pn, &header, &bytes[p + n..])?, first))
}
fn skip(bytes: &[u8], p: &mut usize, n: usize) -> Result<()> {
    *p = p
        .checked_add(n)
        .filter(|v| *v <= bytes.len())
        .ok_or("truncated QUIC frame")?;
    Ok(())
}
fn frames(bytes: &[u8], streams: &mut BTreeMap<u64, Assembly>, total: &mut usize) -> Result<()> {
    let mut p = 0;
    while p < bytes.len() {
        let kind = varint(bytes, &mut p)?;
        match kind {
            0 | 1 | 0x1e => {}
            2 | 3 => {
                varint(bytes, &mut p)?;
                varint(bytes, &mut p)?;
                let count = varint(bytes, &mut p)?;
                varint(bytes, &mut p)?;
                if count > 4096 {
                    return Err("too many QUIC ACK ranges".into());
                }
                for _ in 0..count {
                    varint(bytes, &mut p)?;
                    varint(bytes, &mut p)?;
                }
                if kind == 3 {
                    for _ in 0..3 {
                        varint(bytes, &mut p)?;
                    }
                }
            }
            0x08..=0x0f => {
                let id = varint(bytes, &mut p)?;
                if id & 1 != 0 {
                    return Err("server stream in client packets".into());
                }
                let offset = if kind & 4 != 0 {
                    varint(bytes, &mut p)?
                } else {
                    0
                };
                let n = if kind & 2 != 0 {
                    varint(bytes, &mut p)?
                } else {
                    (bytes.len() - p) as u64
                };
                if offset.checked_add(n).is_none_or(|v| v > MAX_INPUT as u64) {
                    return Err("QUIC stream exceeds limit".into());
                }
                let (offset, n) = (offset as usize, n as usize);
                let body = bytes.get(p..p + n).ok_or("truncated STREAM")?;
                p += n;
                if streams.len() >= 256 && !streams.contains_key(&id) {
                    return Err("too many QUIC streams".into());
                }
                let a = streams.entry(id).or_default();
                if a.end
                    .is_some_and(|end| offset + n > end || kind & 1 != 0 && end != offset + n)
                {
                    return Err("conflicting STREAM final size".into());
                }
                if kind & 1 != 0 {
                    if a.bytes
                        .last_key_value()
                        .is_some_and(|(p, _)| *p >= offset + n)
                    {
                        return Err("STREAM data beyond FIN".into());
                    }
                    a.end = Some(offset + n);
                }
                for (i, b) in body.iter().enumerate() {
                    if let Some(old) = a.bytes.insert(offset + i, *b) {
                        if old != *b {
                            return Err("conflicting STREAM overlap".into());
                        }
                    } else {
                        *total += 1;
                    }
                }
                if *total > MAX_INPUT {
                    return Err("QUIC stream storage exceeds limit".into());
                }
            }
            4 => {
                for _ in 0..3 {
                    varint(bytes, &mut p)?;
                }
            }
            5 | 0x11 | 0x15 => {
                varint(bytes, &mut p)?;
                varint(bytes, &mut p)?;
            }
            6 | 7 | 0x31 => {
                if kind == 6 {
                    varint(bytes, &mut p)?;
                }
                let n =
                    usize::try_from(varint(bytes, &mut p)?).map_err(|_| "QUIC frame overflow")?;
                skip(bytes, &mut p, n)?;
            }
            0x10 | 0x12..=0x14 | 0x16 | 0x17 | 0x19 => {
                varint(bytes, &mut p)?;
            }
            0x18 => {
                varint(bytes, &mut p)?;
                varint(bytes, &mut p)?;
                let n = usize::from(*bytes.get(p).ok_or("short NEW_CONNECTION_ID")?);
                p += 1;
                if !(1..=20).contains(&n) {
                    return Err("invalid NEW_CONNECTION_ID length".into());
                }
                skip(bytes, &mut p, n + 16)?;
            }
            0x1a | 0x1b => skip(bytes, &mut p, 8)?,
            0x1c | 0x1d => {
                varint(bytes, &mut p)?;
                if kind == 0x1c {
                    varint(bytes, &mut p)?;
                }
                let n =
                    usize::try_from(varint(bytes, &mut p)?).map_err(|_| "QUIC close overflow")?;
                skip(bytes, &mut p, n)?;
            }
            0x30 => {
                p = bytes.len();
            }
            _ => return Err("unsupported QUIC application frame".into()),
        }
    }
    Ok(())
}
/// Import client application streams. DCID length is recovered by authenticated
/// trials (0..20), so server CID rotation does not mix plaintext or reset packet
/// numbers. Requires the complete client Initial/Retry sequence in `datagrams`.
/// Peer QPACK capacity must be supplied from the server's measured SETTINGS.
pub fn streams(
    datagrams: &[Vec<u8>],
    log: &KeyLog,
    peer_max_table_capacity: usize,
) -> Result<Http3> {
    let hello = crate::verify::quic::client_crypto(datagrams)?;
    let random = hello.get(6..38).ok_or("short QUIC ClientHello random")?;
    let secret = log.secret("CLIENT_TRAFFIC_SECRET_0", random)?;
    let version = datagrams
        .iter()
        .find_map(|d| {
            d.get(1..5)
                .filter(|_| d.first().is_some_and(|b| b & 128 != 0))
        })
        .ok_or("QUIC version absent")?;
    let prefix = if version == [0x6b, 0x33, 0x43, 0xcf] {
        "quicv2"
    } else {
        "quic"
    };
    let keys = suites(secret)
        .into_iter()
        .map(|s| Keys::new(secret, s, prefix))
        .collect::<Result<Vec<_>>>()?;
    let mut largest = None;
    let mut seen = BTreeMap::new();
    let mut streams = BTreeMap::new();
    let mut total = 0;
    let mut authenticated = false;
    for datagram in datagrams {
        let mut p = 0;
        while p < datagram.len() {
            let bytes = &datagram[p..];
            if bytes[0] & 128 != 0 {
                let mut q = 5;
                let version = bytes.get(1..5).ok_or("short QUIC long header")?;
                for _ in 0..2 {
                    let n = usize::from(*bytes.get(q).ok_or("short CID")?);
                    q += 1;
                    if n > 20 {
                        return Err("invalid CID length".into());
                    }
                    skip(bytes, &mut q, n)?;
                }
                let kind = (bytes[0] >> 4) & 3;
                let v2 = version == [0x6b, 0x33, 0x43, 0xcf];
                if kind == if v2 { 0 } else { 3 } {
                    break;
                }
                if kind == u8::from(v2) {
                    let n =
                        usize::try_from(varint(bytes, &mut q)?).map_err(|_| "token overflow")?;
                    skip(bytes, &mut q, n)?;
                }
                let n = usize::try_from(varint(bytes, &mut q)?).map_err(|_| "packet overflow")?;
                skip(bytes, &mut q, n)?;
                p += q;
                continue;
            }
            let mut opened = None;
            for key in &keys {
                for dcid_len in 0..=20 {
                    if let Ok(value) = number(bytes, 1 + dcid_len, key, largest) {
                        if opened.is_some() {
                            return Err("ambiguous authenticated QUIC packet".into());
                        }
                        opened = Some(value);
                    }
                }
            }
            let (pn, plain, _) = opened.ok_or("QUIC 1-RTT authentication failed")?;
            authenticated = true;
            if let Some(old) = seen.insert(pn, bytes.to_vec()) {
                if old != bytes {
                    return Err("QUIC packet number reused".into());
                }
            } else {
                frames(&plain, &mut streams, &mut total)?;
            }
            largest = Some(largest.map_or(pn, |v: u64| v.max(pn)));
            break;
        }
    }
    if !authenticated || streams.is_empty() {
        return Err("no authenticated QUIC streams".into());
    }
    let streams = streams
        .into_iter()
        .map(|(id, a)| {
            let n = a.bytes.last_key_value().map_or(0, |(p, _)| p + 1);
            if n != a.bytes.len() || a.end.is_some_and(|end| end != n) {
                return Err("QUIC STREAM gap".into());
            }
            Ok(Stream {
                id,
                data: hex::encode(a.bytes.into_values().collect::<Vec<_>>()),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Http3 {
        streams,
        peer_max_table_capacity,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "explicit authenticated-plaintext frame fuzz campaign"]
    fn application_frame_fuzz_campaign() {
        let seeds = [
            vec![0, 1],
            vec![0x0a, 0, 3, 1, 2, 3],
            vec![0x18, 0, 0, 8],
            vec![0x1c, 0, 0, 0],
        ];
        let mut state = 0xbb67ae8584caa73bu64;
        for i in 0..20000 {
            let mut bytes = seeds[i % seeds.len()].clone();
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            if i % 2 == 0 {
                bytes = (0..state as usize % 256)
                    .map(|n| state.wrapping_add(n as u64) as u8)
                    .collect();
            } else if !bytes.is_empty() {
                let at = state as usize % bytes.len();
                bytes[at] ^= (state >> 32) as u8;
            }
            let _ = frames(&bytes, &mut BTreeMap::new(), &mut 0);
        }
        println!("QUIC_FRAME_FUZZ cases=20000 seed=bb67ae8584caa73b");
    }
}
