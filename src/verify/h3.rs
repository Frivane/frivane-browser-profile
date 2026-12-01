//! HTTP/3 first request and SETTINGS from authenticated QUIC streams.
use crate::verify::{quic::varint, Headers, Result, MAX_INPUT};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
/// One fully reassembled directional client QUIC stream, starting at offset zero.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stream {
    /// QUIC stream ID; only client bidirectional/unidirectional streams qualify.
    pub id: u64,
    /// Authenticated plaintext stream bytes, hex encoded.
    pub data: String,
}
/// Decrypted HTTP/3 input. Secrets and packet endpoints are never stored here.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Http3 {
    /// Client streams in ascending initiation order; duplicates are refused.
    pub streams: Vec<Stream>,
    /// Server's SETTINGS_QPACK_MAX_TABLE_CAPACITY (default zero if absent).
    pub peer_max_table_capacity: usize,
}
/// Ordered first SETTINGS and decoded first request.
#[derive(Clone, Debug)]
pub struct FirstFrames {
    /// Client SETTINGS pairs in wire order, including unknown/GREASE IDs.
    pub settings: Vec<(u64, u64)>,
    /// First client bidirectional request; no fabricated empty request.
    pub headers: Headers,
}
fn frame<'a>(bytes: &'a [u8], p: &mut usize) -> Result<(u64, &'a [u8])> {
    let kind = varint(bytes, p)?;
    let n = usize::try_from(varint(bytes, p)?).map_err(|_| "H3 frame overflow")?;
    let end = p.checked_add(n).ok_or("H3 frame overflow")?;
    let body = bytes.get(*p..end).ok_or("truncated H3 frame")?;
    *p = end;
    Ok((kind, body))
}
/// Decode RFC 9114 control/request streams and RFC 9204 QPACK. Partial inputs,
/// duplicate critical streams, forbidden SETTINGS and blocked sections fail.
pub fn parse(input: &Http3) -> Result<FirstFrames> {
    let mut seen = BTreeSet::new();
    let mut settings = None;
    let mut encoder = None;
    let mut decoder = false;
    let mut request = None;
    let mut total = 0usize;
    for stream in &input.streams {
        if stream.id > (1u64 << 62) - 1 || !seen.insert(stream.id) {
            return Err("invalid/duplicate H3 stream ID".into());
        }
        let bytes = crate::verify::model::decode(&stream.data)?;
        total = total.checked_add(bytes.len()).ok_or("H3 input overflow")?;
        if total > MAX_INPUT {
            return Err("H3 streams exceed limit".into());
        }
        let mut p = 0;
        match stream.id & 3 {
            0 => {
                if request.as_ref().is_none_or(|(id, _)| stream.id < *id) {
                    let mut block = None;
                    while p < bytes.len() {
                        let (kind, body) = frame(&bytes, &mut p)?;
                        match kind {
                            1 => {
                                block = Some(body.to_vec());
                                break;
                            }
                            0 | 3 | 4 | 5 | 7 | 0xd => {
                                return Err("forbidden frame before H3 request HEADERS".into())
                            }
                            _ => {}
                        }
                    }
                    request = Some((stream.id, block.ok_or("H3 request HEADERS absent")?));
                }
            }
            2 => match varint(&bytes, &mut p)? {
                0 => {
                    if settings.is_some() {
                        return Err("duplicate H3 control stream".into());
                    }
                    let (kind, body) = frame(&bytes, &mut p)?;
                    if kind != 4 {
                        return Err("H3 control must begin with SETTINGS".into());
                    }
                    let mut pairs = Vec::new();
                    let mut ids = BTreeSet::new();
                    let mut q = 0;
                    while q < body.len() {
                        let id = varint(body, &mut q)?;
                        let value = varint(body, &mut q)?;
                        if !ids.insert(id) || matches!(id, 2..=5) {
                            return Err("duplicate/forbidden H3 SETTINGS".into());
                        }
                        if matches!(id, 8 | 0x33) && value > 1 {
                            return Err("invalid boolean H3 SETTINGS".into());
                        }
                        pairs.push((id, value));
                    }
                    settings = Some(pairs);
                    while p < bytes.len() {
                        if matches!(frame(&bytes, &mut p)?.0, 0 | 1 | 4 | 5) {
                            return Err("forbidden H3 control frame".into());
                        }
                    }
                }
                2 => {
                    if encoder.replace(bytes[p..].to_vec()).is_some() {
                        return Err("duplicate QPACK encoder stream".into());
                    }
                }
                3 => {
                    if decoder {
                        return Err("duplicate QPACK decoder stream".into());
                    }
                    decoder = true;
                }
                1 => return Err("client push stream forbidden".into()),
                _ => {}
            },
            _ => return Err("server stream in client H3 evidence".into()),
        }
    }
    let (_, block) = request.ok_or("H3 first request absent")?;
    Ok(FirstFrames {
        settings: settings.ok_or("H3 SETTINGS absent")?,
        headers: crate::verify::qpack::decode(
            &block,
            &encoder.unwrap_or_default(),
            input.peer_max_table_capacity,
        )?,
    })
}
