//! Structural observations of a bounded authenticated Initial prefix.
use crate::verify::{
    quic::{cid, open, varint},
    Result, MAX_INPUT,
};
use serde_json::{json, Value};
/// Observe frame order, fragmentation, padding and packet-number/CID widths.
pub(crate) fn flight(datagrams: &[Vec<u8>], expected: Option<&[u8]>) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    let mut largest = None;
    let mut ranges = Vec::new();
    for (datagram, d) in datagrams.iter().take(16).enumerate() {
        if d.len() > MAX_INPUT {
            return Err("Initial datagram exceeds limit".into());
        }
        let mut p = 0;
        while p < d.len() && d[p] & 128 != 0 {
            let b = &d[p..];
            let version = u32::from_be_bytes(
                b.get(1..5)
                    .ok_or("short Initial header")?
                    .try_into()
                    .map_err(|_| "Initial version")?,
            );
            let initial = match version {
                1 | 0xff00001b | 0xff00001d => 0,
                0x6b3343cf => 1,
                _ => return Err("unsupported Initial version".into()),
            };
            if b[0] >> 4 & 3 != initial {
                return Err("non-Initial packet in first flight".into());
            }
            let mut q = 5;
            let dcid = cid(b, &mut q)?;
            let scid = cid(b, &mut q)?;
            let token = usize::try_from(varint(b, &mut q)?).map_err(|_| "token overflow")?;
            q = q
                .checked_add(token)
                .filter(|v| *v <= b.len())
                .ok_or("truncated token")?;
            let n = usize::try_from(varint(b, &mut q)?).map_err(|_| "packet overflow")?;
            let end = q
                .checked_add(n)
                .filter(|v| *v <= b.len())
                .ok_or("short Initial")?;
            let (pn, plain, width) = open(&b[..end], q, version, dcid, largest)?;
            largest = Some(largest.map_or(pn, |n: u64| n.max(pn)));
            let frames = frames(&plain, expected)?;
            for frame in &frames {
                if frame["kind"] == "crypto" {
                    let start = frame["offset"].as_u64().ok_or("CRYPTO offset")?;
                    let length = frame["length"].as_u64().ok_or("CRYPTO length")?;
                    ranges.push((
                        start,
                        start.checked_add(length).ok_or("CRYPTO range overflow")?,
                    ));
                }
            }
            let trailing = &b[end..];
            let zeros = if trailing.iter().all(|v| *v == 0) {
                trailing.len()
            } else {
                0
            };
            out.push(json!({"datagram":datagram,"datagram_size":d.len(),"dcid_length":dcid.len(),"scid_length":scid.len(),"packet_number":pn,"version":version,"token_length":token,"reserved_bits":0,"packet_number_length":width,"frames":frames,"trailing_zero_bytes":zeros}));
            p += end;
        }
        // Preserve the historical two-datagram sample where it is sufficient.
        // Fragmented hellos may need a larger prefix; authenticate those bytes too.
        if datagram >= 1 && expected.is_none_or(|hello| covered(&ranges) >= hello.len() as u64) {
            break;
        }
    }
    if out.is_empty() {
        return Err("Initial first flight absent".into());
    }
    Ok(out)
}

fn covered(ranges: &[(u64, u64)]) -> u64 {
    let mut ranges = ranges.to_vec();
    ranges.sort_unstable();
    let mut end = 0;
    for (start, stop) in ranges {
        if start > end {
            break;
        }
        end = end.max(stop);
    }
    end
}

fn frames(plain: &[u8], expected: Option<&[u8]>) -> Result<Vec<Value>> {
    let mut frames = Vec::new();
    let mut k = 0;
    while k < plain.len() {
        let kind = varint(plain, &mut k)?;
        match kind {
            0 => {
                let mut length = 1;
                while plain.get(k) == Some(&0) {
                    length += 1;
                    k += 1;
                }
                frames.push(json!({"kind":"padding","length":length}));
            }
            1 => frames.push(json!({"kind":"ping"})),
            6 => {
                let offset = varint(plain, &mut k)?;
                let length = varint(plain, &mut k)?;
                let n = usize::try_from(length).map_err(|_| "CRYPTO overflow")?;
                if let Some(hello) = expected {
                    let offset = usize::try_from(offset).map_err(|_| "CRYPTO offset overflow")?;
                    if hello.get(offset..offset.checked_add(n).ok_or("CRYPTO overflow")?)
                        != plain.get(k..k.checked_add(n).ok_or("CRYPTO overflow")?)
                    {
                        return Err("Initial fragment and explicit CRYPTO disagree".into());
                    }
                }
                k = k
                    .checked_add(n)
                    .filter(|v| *v <= plain.len())
                    .ok_or("short CRYPTO frame")?;
                frames.push(json!({"kind":"crypto","offset":offset,"length":length}));
            }
            _ => return Err("unsupported structural Initial frame".into()),
        }
    }
    Ok(frames)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "explicit authenticated Initial plaintext fuzz campaign"]
    fn initial_frame_fuzz_campaign() {
        let mut state = 0x3c6ef372fe94f82bu64;
        for i in 0..20000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut bytes = if i % 2 == 0 {
                vec![6, 0, 3, 1, 2, 3, 0, 0, 1]
            } else {
                (0..state as usize % 256)
                    .map(|n| state.wrapping_add(n as u64) as u8)
                    .collect()
            };
            if !bytes.is_empty() {
                let at = state as usize % bytes.len();
                bytes[at] ^= (state >> 32) as u8;
            }
            let _ = frames(&bytes, None);
        }
        println!("INITIAL_FRAME_FUZZ cases=20000 seed=3c6ef372fe94f82b");
    }
}
