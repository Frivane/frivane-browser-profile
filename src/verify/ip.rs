//! Bounded IP defragmentation and transport demultiplexing.
use crate::verify::{Result, MAX_INPUT};
use std::collections::BTreeMap;

pub(crate) struct Packet {
    pub protocol: u8,
    pub key: Vec<u8>,
    pub session: Vec<u8>,
    pub seq: u32,
    pub flags: u8,
    pub payload: Vec<u8>,
}
#[derive(Default)]
pub(crate) struct Reassembler {
    fragments: BTreeMap<Vec<u8>, Fragments>,
    buffered: usize,
}
#[derive(Default)]
struct Fragments {
    bytes: BTreeMap<usize, u8>,
    end: Option<usize>,
}
fn word(b: &[u8], p: usize) -> Result<u16> {
    Ok(u16::from_be_bytes(
        b.get(p..p + 2)
            .ok_or("short IP field")?
            .try_into()
            .map_err(|_| "IP field")?,
    ))
}
impl Reassembler {
    pub fn finish(&self) -> Result<()> {
        if self.fragments.is_empty() {
            Ok(())
        } else {
            Err("incomplete IP fragments".into())
        }
    }
    fn fragment(
        &mut self,
        key: Vec<u8>,
        offset: usize,
        more: bool,
        body: &[u8],
        ipv6: bool,
    ) -> Result<Option<Vec<u8>>> {
        let end = offset
            .checked_add(body.len())
            .filter(|v| *v <= 65535)
            .ok_or("IP fragment exceeds limit")?;
        if body.is_empty() || more && !body.len().is_multiple_of(8) {
            return Err("invalid fragment alignment".into());
        }
        if self.fragments.len() >= 256 && !self.fragments.contains_key(&key) {
            return Err("too many fragment sets".into());
        }
        let f = self.fragments.entry(key.clone()).or_default();
        if f.end.is_some_and(|n| end > n || !more && end != n) {
            return Err("conflicting fragment length".into());
        }
        if !more {
            if f.bytes.last_key_value().is_some_and(|(p, _)| *p >= end) {
                return Err("fragment beyond final length".into());
            }
            f.end = Some(end);
        }
        for (i, b) in body.iter().enumerate() {
            if let Some(old) = f.bytes.insert(offset + i, *b) {
                if ipv6 || old != *b {
                    return Err("overlapping IP fragments".into());
                }
            } else {
                self.buffered += 1;
            }
        }
        if self.buffered > MAX_INPUT {
            return Err("fragment storage exceeds limit".into());
        }
        if f.end.is_some_and(|n| f.bytes.len() == n) {
            let f = self.fragments.remove(&key).ok_or("fragment state")?;
            self.buffered -= f.bytes.len();
            return Ok(Some(f.bytes.into_values().collect()));
        }
        Ok(None)
    }
    pub fn packet(&mut self, link: u32, frame: &[u8]) -> Result<Option<Packet>> {
        let start = match link {
            1 => {
                let mut offset = 14;
                let mut typ = word(frame, 12)?;
                while matches!(typ, 0x8100 | 0x88a8) {
                    typ = word(frame, offset + 2)?;
                    offset += 4;
                }
                if !matches!(typ, 0x0800 | 0x86dd) {
                    return Ok(None);
                }
                offset
            }
            101 | 228 | 229 => 0,
            0 | 108 => 4,
            113 => {
                if !matches!(word(frame, 14)?, 0x0800 | 0x86dd) {
                    return Ok(None);
                }
                16
            }
            276 => {
                if !matches!(word(frame, 0)?, 0x0800 | 0x86dd) {
                    return Ok(None);
                }
                20
            }
            _ => return Err("unsupported capture link type".into()),
        };
        let ip = frame.get(start..).ok_or("truncated link header")?;
        let (mut protocol, addresses, mut data) = match ip.first().map(|b| b >> 4) {
            Some(4) => {
                let header = usize::from(ip[0] & 15) * 4;
                let packet = ip
                    .get(..word(ip, 2)? as usize)
                    .filter(|p| p.len() >= 20 && header >= 20)
                    .ok_or("invalid IPv4 length")?;
                let proto = packet[9];
                let addr = packet[12..20].to_vec();
                let body = packet.get(header..).ok_or("invalid IPv4 IHL")?;
                let bits = word(packet, 6)?;
                let data = if bits & 0x3fff != 0 {
                    let mut key = vec![4, proto];
                    key.extend(&addr);
                    key.extend(&packet[4..6]);
                    let Some(data) = self.fragment(
                        key,
                        (bits as usize & 0x1fff) * 8,
                        bits & 0x2000 != 0,
                        body,
                        false,
                    )?
                    else {
                        return Ok(None);
                    };
                    data
                } else {
                    body.to_vec()
                };
                (proto, addr, data)
            }
            Some(6) => {
                let packet = ip
                    .get(..40 + word(ip, 4)? as usize)
                    .filter(|p| p.len() >= 40)
                    .ok_or("truncated IPv6")?;
                (packet[6], packet[8..40].to_vec(), packet[40..].to_vec())
            }
            _ => return Err("invalid IP version".into()),
        };
        if addresses.len() == 32 {
            let mut count = 0;
            let mut fragmented = false;
            while matches!(protocol, 0 | 43 | 44 | 51 | 60) {
                count += 1;
                if count > 16 {
                    return Err("too many IPv6 extension headers".into());
                }
                let next = *data.first().ok_or("short IPv6 extension")?;
                if protocol == 44 {
                    if fragmented || data.len() < 8 {
                        return Err("invalid IPv6 fragment header".into());
                    }
                    fragmented = true;
                    let bits = word(&data, 2)?;
                    if bits & 6 != 0 || data[1] != 0 {
                        return Err("IPv6 fragment reserved bits".into());
                    }
                    let mut key = vec![6, next];
                    key.extend(&addresses);
                    key.extend(&data[4..8]);
                    if bits & 0xfff9 != 0 {
                        let Some(body) = self.fragment(
                            key,
                            (bits & 0xfff8) as usize,
                            bits & 1 != 0,
                            &data[8..],
                            true,
                        )?
                        else {
                            return Ok(None);
                        };
                        data = body;
                    } else {
                        data = data[8..].to_vec();
                    }
                } else {
                    let n = usize::from(*data.get(1).ok_or("short IPv6 extension")?);
                    let n = if protocol == 51 {
                        (n + 2) * 4
                    } else {
                        (n + 1) * 8
                    };
                    data = data.get(n..).ok_or("truncated IPv6 extension")?.to_vec();
                }
                protocol = next;
            }
        }
        if protocol == 50 {
            return Err("ESP cannot be decoded without IPsec keys".into());
        }
        if !matches!(protocol, 6 | 17) {
            return Ok(None);
        }
        let ports = data.get(..4).ok_or("truncated ports")?;
        let half = addresses.len() / 2;
        let mut src = addresses[..half].to_vec();
        src.extend(&ports[..2]);
        let mut dst = addresses[half..].to_vec();
        dst.extend(&ports[2..]);
        let mut key = vec![protocol];
        key.extend(&src);
        key.extend(&dst);
        let mut session = vec![protocol];
        if src <= dst {
            session.extend(&src);
            session.extend(&dst);
        } else {
            session.extend(&dst);
            session.extend(&src);
        }
        let (seq, flags, payload) = if protocol == 6 {
            let head = usize::from(*data.get(12).ok_or("short TCP")? >> 4) * 4;
            let flags = *data.get(13).ok_or("short TCP")?;
            if head < 20 {
                return Err("invalid TCP data offset".into());
            }
            let seq = u32::from_be_bytes(
                data.get(4..8)
                    .ok_or("short TCP")?
                    .try_into()
                    .map_err(|_| "TCP sequence")?,
            )
            .wrapping_add(u32::from(flags & 2 != 0));
            (
                seq,
                flags,
                data.get(head..).ok_or("truncated TCP header")?.to_vec(),
            )
        } else {
            (
                0,
                0,
                data.get(8..word(&data, 4)? as usize)
                    .ok_or("invalid UDP length")?
                    .to_vec(),
            )
        };
        Ok(Some(Packet {
            protocol,
            key,
            session,
            seq,
            flags,
            payload,
        }))
    }
}
