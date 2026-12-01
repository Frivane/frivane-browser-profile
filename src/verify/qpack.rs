//! RFC 9204 field sections and encoder instructions, with bounded dynamic state.
use crate::verify::qpack_static::STATIC;
use crate::verify::{Headers, Result};
use std::collections::{BTreeMap, BTreeSet};
type Field = (String, String);
const LIMIT: usize = 65536;

fn integer(bytes: &[u8], p: &mut usize, prefix: u8) -> Result<usize> {
    let mask = (1usize << prefix) - 1;
    let mut value = usize::from(*bytes.get(*p).ok_or("truncated QPACK integer")?) & mask;
    *p += 1;
    if value < mask {
        return Ok(value);
    }
    for shift in (0..=56).step_by(7) {
        let b = *bytes.get(*p).ok_or("truncated QPACK integer")?;
        *p += 1;
        value = value
            .checked_add(
                usize::from(b & 127)
                    .checked_shl(shift)
                    .ok_or("QPACK integer overflow")?,
            )
            .ok_or("QPACK integer overflow")?;
        if b & 128 == 0 {
            return Ok(value);
        }
    }
    Err("QPACK integer overflow".into())
}
fn string(bytes: &[u8], p: &mut usize, prefix: u8) -> Result<String> {
    let huffman = *bytes.get(*p).ok_or("truncated QPACK string")? & (1 << prefix) != 0;
    let n = integer(bytes, p, prefix)?;
    if n > LIMIT {
        return Err("QPACK string exceeds limit".into());
    }
    let raw = bytes
        .get(*p..p.checked_add(n).ok_or("QPACK string overflow")?)
        .ok_or("truncated QPACK string")?;
    *p += n;
    let value = if huffman {
        let mut out = Vec::new();
        httlib_huffman::decode(raw, &mut out, httlib_huffman::DecoderSpeed::FourBits)
            .map_err(|_| "invalid QPACK Huffman")?;
        out
    } else {
        raw.to_vec()
    };
    if value.len() > LIMIT {
        return Err("decoded QPACK string exceeds limit".into());
    }
    String::from_utf8(value).map_err(|_| "non-UTF8 QPACK field".into())
}
fn static_field(i: usize) -> Result<Field> {
    STATIC
        .get(i)
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .ok_or("invalid QPACK static index".into())
}
#[derive(Default)]
struct Table {
    fields: BTreeMap<usize, Field>,
    count: usize,
    capacity: usize,
    size: usize,
}
impl Table {
    fn evict(&mut self) {
        while self.size > self.capacity {
            let Some((_, (n, v))) = self.fields.pop_first() else {
                break;
            };
            self.size -= n.len() + v.len() + 32;
        }
    }
    fn get(&self, i: usize) -> Result<Field> {
        self.fields
            .get(&i)
            .cloned()
            .ok_or("missing/evicted QPACK dynamic index".into())
    }
    fn relative(&self, i: usize) -> Result<Field> {
        self.get(
            self.count
                .checked_sub(i + 1)
                .ok_or("invalid QPACK relative index")?,
        )
    }
    fn insert(&mut self, f: Field) -> Result<()> {
        let size = f.0.len() + f.1.len() + 32;
        if size > self.capacity {
            return Err("QPACK insertion exceeds capacity".into());
        }
        self.size += size;
        self.fields.insert(self.count, f);
        self.count += 1;
        self.evict();
        Ok(())
    }
    fn encoder(&mut self, bytes: &[u8], max: usize) -> Result<()> {
        let mut p = 0;
        while p < bytes.len() {
            let b = bytes[p];
            if b & 128 != 0 {
                let index = integer(bytes, &mut p, 6)?;
                let name = if b & 64 != 0 {
                    static_field(index)?
                } else {
                    self.relative(index)?
                }
                .0;
                let value = string(bytes, &mut p, 7)?;
                self.insert((name, value))?;
            } else if b & 64 != 0 {
                let name = string(bytes, &mut p, 5)?;
                let value = string(bytes, &mut p, 7)?;
                self.insert((name, value))?;
            } else if b & 32 != 0 {
                let capacity = integer(bytes, &mut p, 5)?;
                if capacity > max {
                    return Err("QPACK capacity exceeds peer setting".into());
                }
                self.capacity = capacity;
                self.evict();
            } else {
                let i = integer(bytes, &mut p, 5)?;
                self.insert(self.relative(i)?)?;
            }
        }
        Ok(())
    }
}
/// Decode a QPACK field section and its reassembled encoder stream (without the
/// stream-type prefix). The peer's measured maximum capacity is mandatory for
/// dynamic references. Missing instructions and evicted references are errors.
pub fn decode(block: &[u8], encoder: &[u8], max_capacity: usize) -> Result<Headers> {
    if block.len() > LIMIT || encoder.len() > LIMIT || max_capacity > LIMIT {
        return Err("QPACK input/capacity exceeds limit".into());
    }
    let mut table = Table::default();
    table.encoder(encoder, max_capacity)?;
    let mut p = 0;
    let encoded = integer(block, &mut p, 8)?;
    let required = if encoded == 0 {
        0
    } else {
        let range = 2 * (max_capacity / 32);
        if range == 0 || encoded > range {
            return Err("invalid QPACK Required Insert Count".into());
        }
        let max_value = table.count + max_capacity / 32;
        let mut required = (max_value / range) * range + encoded - 1;
        if required > max_value {
            required = required
                .checked_sub(range)
                .ok_or("invalid QPACK insert wrap")?;
        }
        if required == 0 || required > table.count {
            return Err("blocked/incomplete QPACK field section".into());
        }
        required
    };
    let sign = *block.get(p).ok_or("missing QPACK Delta Base")? & 128 != 0;
    let delta = integer(block, &mut p, 7)?;
    let base = if sign {
        required
            .checked_sub(delta + 1)
            .ok_or("invalid QPACK Base")?
    } else {
        required.checked_add(delta).ok_or("QPACK Base overflow")?
    };
    let mut fields = Vec::new();
    let mut size = 0;
    let mut largest_ref = None;
    while p < block.len() {
        let b = block[p];
        let (prefix, indexed, post, is_static) = if b & 128 != 0 {
            (6, true, false, b & 64 != 0)
        } else if b & 64 != 0 {
            (4, false, false, b & 16 != 0)
        } else if b & 32 != 0 {
            let name = string(block, &mut p, 3)?;
            let value = string(block, &mut p, 7)?;
            size += name.len() + value.len() + 32;
            if size > LIMIT {
                return Err("decoded QPACK headers exceed limit".into());
            }
            fields.push((name, value));
            continue;
        } else if b & 16 != 0 {
            (4, true, true, false)
        } else {
            (3, false, true, false)
        };
        let index = integer(block, &mut p, prefix)?;
        let (name, mut value) = if is_static {
            static_field(index)?
        } else {
            let absolute = if post {
                base.checked_add(index)
            } else {
                base.checked_sub(index + 1)
            }
            .ok_or("invalid QPACK field index")?;
            if absolute >= required {
                return Err("QPACK reference exceeds Required Insert Count".into());
            }
            largest_ref = Some(largest_ref.map_or(absolute, |v: usize| v.max(absolute)));
            table.get(absolute)?
        };
        if !indexed {
            value = string(block, &mut p, 7)?;
        }
        size += name.len() + value.len() + 32;
        if size > LIMIT {
            return Err("decoded QPACK headers exceed limit".into());
        }
        fields.push((name, value));
    }
    if largest_ref.map_or(0, |v| v + 1) != required {
        return Err("QPACK Required Insert Count inconsistent".into());
    }
    request(fields, "3")
}
/// Validate request semantics shared by HPACK/QPACK imports.
pub(crate) fn request(fields: Vec<Field>, version: &str) -> Result<Headers> {
    let mut pseudo = Vec::new();
    let mut ordinary = Vec::new();
    let mut seen = BTreeSet::new();
    let mut method = None;
    for (name, value) in fields {
        if value.bytes().any(|b| matches!(b, 0 | 10 | 13)) {
            return Err("invalid header value".into());
        }
        if name.starts_with(':') {
            if !ordinary.is_empty()
                || !seen.insert(name.clone())
                || !matches!(
                    name.as_str(),
                    ":method" | ":scheme" | ":authority" | ":path" | ":protocol"
                )
            {
                return Err("invalid pseudo-header order/name".into());
            }
            if name == ":method" {
                method = Some(value);
            }
            pseudo.push(name);
        } else {
            if name.is_empty()
                || !name.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
                })
            {
                return Err("invalid header name".into());
            }
            ordinary.push((name, value));
        }
    }
    let method = method.ok_or("request method absent")?;
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-') {
        return Err("invalid method".into());
    }
    if method != "CONNECT" && (!seen.contains(":scheme") || !seen.contains(":path")) {
        return Err("request pseudo-header absent".into());
    }
    Ok(Headers {
        method,
        version: version.into(),
        pseudo,
        ordinary,
    })
}
