//! Complete request inventory from one decrypted H2 client connection.
use crate::verify::{Headers, Result};
use serde::Serialize;
use std::collections::BTreeMap;
/// A decoded request and stream-local controls; no DATA bodies are retained.
#[derive(Clone, Debug, Serialize)]
pub struct Request {
    /// Request stream ID.
    pub stream_id: u32,
    /// Decoded ordered request headers.
    pub headers: Headers,
    /// HEADERS priority, None means observed absence.
    pub priority: Option<(bool, u32, u8)>,
    /// Total captured stream WINDOW_UPDATE increment, None means absent.
    pub window_increment: Option<u32>,
}
/// Parse every complete request, retaining HPACK state between header blocks.
/// Gaps, incomplete blocks, interleaved CONTINUATION and oversized input fail.
pub fn parse(bytes: &[u8]) -> Result<Vec<Request>> {
    if !bytes.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        || bytes.len() > crate::verify::MAX_INPUT
    {
        return Err("invalid H2 request inventory input".into());
    }
    let mut decoder = httlib_hpack::Decoder::default();
    let mut out = Vec::<Request>::new();
    let mut p = 24;
    let mut pending = None;
    let mut block = Vec::new();
    let mut priority = None;
    let mut windows = BTreeMap::<u32, u32>::new();
    while p < bytes.len() {
        let head = bytes.get(p..p + 9).ok_or("short H2 inventory frame")?;
        let n = ((head[0] as usize) << 16) | ((head[1] as usize) << 8) | head[2] as usize;
        let kind = head[3];
        let flags = head[4];
        let id = u32::from_be_bytes(head[5..9].try_into().map_err(|_| "H2 stream")?) & 0x7fffffff;
        p += 9;
        let body = bytes.get(p..p + n).ok_or("short H2 inventory body")?;
        p += n;
        if pending.is_some() && (kind != 9 || pending != Some(id)) {
            return Err("interleaved H2 inventory CONTINUATION".into());
        }
        match kind {
            1 => {
                if id == 0 {
                    return Err("H2 request stream zero".into());
                }
                if out.iter().any(|r| r.stream_id == id) {
                    return Err("H2 trailers are outside request inventory scope".into());
                }
                let (mut a, mut b) = (0, body.len());
                if flags & 8 != 0 {
                    a = 1;
                    b = b
                        .checked_sub(usize::from(*body.first().ok_or("short HEADERS padding")?))
                        .ok_or("invalid HEADERS padding")?;
                }
                priority = None;
                if flags & 32 != 0 {
                    let v = body.get(a..a + 5).ok_or("short HEADERS priority")?;
                    let raw = u32::from_be_bytes(v[..4].try_into().map_err(|_| "priority")?);
                    priority = Some((raw >> 31 != 0, raw & 0x7fffffff, v[4]));
                    a += 5;
                }
                block.extend(body.get(a..b).ok_or("invalid HEADERS layout")?);
                pending = Some(id);
            }
            9 => {
                if pending != Some(id) {
                    return Err("unexpected inventory CONTINUATION".into());
                }
                block.extend(body);
            }
            8 if id != 0 => {
                if body.len() != 4 {
                    return Err("invalid stream WINDOW_UPDATE".into());
                }
                let n = u32::from_be_bytes(body.try_into().map_err(|_| "window")?) & 0x7fffffff;
                if n == 0 {
                    return Err("zero stream window".into());
                }
                let window = windows.entry(id).or_default();
                *window = window.checked_add(n).ok_or("stream window overflow")?;
            }
            _ => {}
        }
        if block.len() > 65536 {
            return Err("inventory HPACK exceeds limit".into());
        }
        if pending.is_some() && flags & 4 != 0 && matches!(kind, 1 | 9) {
            let mut headers = Vec::with_capacity(512);
            decoder
                .decode_exact(&mut block, &mut headers)
                .map_err(|_| "invalid inventory HPACK")?;
            if !block.is_empty() {
                return Err("too many inventory headers".into());
            }
            let pairs = headers
                .into_iter()
                .map(|(n, v, _)| {
                    Ok((
                        String::from_utf8(n).map_err(|_| "non-UTF8 name")?,
                        String::from_utf8(v).map_err(|_| "non-UTF8 value")?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            out.push(Request {
                stream_id: id,
                headers: crate::verify::qpack::request(pairs, "2")?,
                priority,
                window_increment: None,
            });
            pending = None;
            if out.len() > 256 {
                return Err("too many H2 requests".into());
            }
        }
    }
    if pending.is_some() {
        return Err("incomplete H2 request block".into());
    }
    for request in &mut out {
        request.window_increment = windows.get(&request.stream_id).copied();
    }
    Ok(out)
}
