//! Strict parsing of a decrypted HTTP/2 connection prefix and first request.
use crate::verify::{Headers, Result};
/// Decoded PRIORITY tuple: stream ID, exclusive, dependency, weight (1..=256).
pub type Priority = (u32, bool, u32, u16);
/// First-frame fingerprint data. HEADERS priority is distinct from PRIORITY frames.
#[derive(Clone, Debug)]
pub struct FirstFrames {
    /// First SETTINGS in wire order.
    pub settings: Vec<(u16, u32)>,
    /// Sum of connection WINDOW_UPDATE increments before the first request.
    pub window: u32,
    /// Standalone PRIORITY frames before the first request.
    pub priorities: Vec<Priority>,
    /// HEADERS priority, with wire weight octet (0..=255).
    pub headers_priority: Option<(bool, u32, u8)>,
    /// First request, if its complete HPACK header block was supplied.
    pub headers: Option<Headers>,
    /// Stream ID of the first decoded request.
    pub first_stream_id: Option<u32>,
}
/// Parse a connection preface followed by whole frames. Encrypted TLS must be
/// decrypted before this API; no TLS key log or private keys are consumed.
pub fn parse(bytes: &[u8]) -> Result<FirstFrames> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if !bytes.starts_with(PREFACE) || bytes.len() > crate::verify::MAX_INPUT {
        return Err("invalid H2 preface".into());
    }
    let mut pos = PREFACE.len();
    let mut result = FirstFrames {
        settings: Vec::new(),
        window: 0,
        priorities: Vec::new(),
        headers_priority: None,
        headers: None,
        first_stream_id: None,
    };
    let mut first = true;
    let mut block = Vec::new();
    let mut pending = None;
    while pos < bytes.len() {
        let head = bytes.get(pos..pos + 9).ok_or("truncated H2 frame header")?;
        let len = ((head[0] as usize) << 16) | ((head[1] as usize) << 8) | head[2] as usize;
        let kind = head[3];
        let flags = head[4];
        let stream = u32::from_be_bytes(head[5..9].try_into().expect("four bytes")) & 0x7fffffff;
        pos += 9;
        let body = bytes.get(pos..pos + len).ok_or("truncated H2 frame body")?;
        pos += len;
        if first && (kind != 4 || flags & 1 != 0 || stream != 0) {
            return Err("H2 first frame must be SETTINGS".into());
        }
        if pending.is_some() && (kind != 9 || pending != Some(stream)) {
            return Err("interleaved H2 CONTINUATION".into());
        }
        match kind {
            4 => {
                if stream != 0
                    || flags & 1 != 0 && !body.is_empty()
                    || !body.len().is_multiple_of(6)
                {
                    return Err("invalid SETTINGS".into());
                }
                if first {
                    let mut seen = std::collections::BTreeSet::new();
                    for pair in body.chunks_exact(6) {
                        let id = u16::from_be_bytes([pair[0], pair[1]]);
                        if !seen.insert(id) {
                            return Err("duplicate SETTINGS id".into());
                        }
                        result.settings.push((
                            id,
                            u32::from_be_bytes(pair[2..].try_into().expect("four bytes")),
                        ));
                    }
                }
            }
            8 => {
                if body.len() != 4 {
                    return Err("invalid WINDOW_UPDATE".into());
                }
                let increment =
                    u32::from_be_bytes(body.try_into().expect("four bytes")) & 0x7fffffff;
                if increment == 0 {
                    return Err("zero WINDOW_UPDATE".into());
                }
                if stream == 0 {
                    result.window = result
                        .window
                        .checked_add(increment)
                        .ok_or("window overflow")?;
                }
            }
            2 => {
                if stream == 0 || body.len() != 5 {
                    return Err("invalid PRIORITY".into());
                }
                let (e, d, w) = priority(body)?;
                result.priorities.push((stream, e, d, u16::from(w) + 1));
            }
            1 => {
                if stream == 0 {
                    return Err("HEADERS on stream zero".into());
                }
                let (mut start, mut end) = (0, body.len());
                if flags & 8 != 0 {
                    let pad = *body.first().ok_or("missing HEADERS padding")? as usize;
                    start = 1;
                    end = end.checked_sub(pad).ok_or("invalid HEADERS padding")?;
                }
                if flags & 32 != 0 {
                    result.headers_priority = Some(priority(
                        body.get(start..start + 5)
                            .ok_or("truncated HEADERS priority")?,
                    )?);
                    start += 5;
                }
                block.extend_from_slice(body.get(start..end).ok_or("invalid HEADERS layout")?);
                pending = Some(stream);
            }
            9 => {
                if pending != Some(stream) {
                    return Err("unexpected CONTINUATION".into());
                }
                block.extend_from_slice(body);
            }
            _ => {}
        }
        first = false;
        if block.len() > 65536 {
            return Err("HPACK header block exceeds limit".into());
        }
        if pending.is_some() && flags & 4 != 0 && matches!(kind, 1 | 9) {
            result.first_stream_id = pending;
            result.headers = Some(decode_headers(block)?);
            return Ok(result);
        }
    }
    if first || pending.is_some() {
        return Err("incomplete H2 first frames".into());
    }
    Ok(result)
}
fn priority(body: &[u8]) -> Result<(bool, u32, u8)> {
    let raw = u32::from_be_bytes(
        body.get(..4)
            .ok_or("invalid priority")?
            .try_into()
            .expect("four bytes"),
    );
    Ok((
        raw >> 31 != 0,
        raw & 0x7fffffff,
        *body.get(4).ok_or("missing priority weight")?,
    ))
}
fn decode_headers(mut block: Vec<u8>) -> Result<Headers> {
    let mut decoder = httlib_hpack::Decoder::default();
    let mut out = Vec::with_capacity(512);
    decoder
        .decode_exact(&mut block, &mut out)
        .map_err(|_| "invalid HPACK")?;
    if !block.is_empty() {
        return Err("too many decoded headers".into());
    }
    let mut pseudo = Vec::new();
    let mut ordinary = Vec::new();
    let mut method = None;
    for (n, v, _) in out {
        let name = String::from_utf8(n).map_err(|_| "non-UTF8 header name")?;
        let value = String::from_utf8(v).map_err(|_| "non-UTF8 header value")?;
        if name.starts_with(':') {
            if !ordinary.is_empty() || pseudo.contains(&name) {
                return Err("invalid pseudo-header order/duplicate".into());
            }
            if name == ":method" {
                method = Some(value);
            }
            pseudo.push(name);
        } else {
            ordinary.push((name, value));
        }
    }
    Ok(Headers {
        method: method.ok_or("request method absent")?,
        version: "2".into(),
        pseudo,
        ordinary,
    })
}
