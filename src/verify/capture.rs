//! Pure Rust PCAP/PCAPNG parsing. Addresses are used only as temporary flow keys;
//! no endpoint appears in returned data, errors or reports.
use crate::verify::{Provenance, Reference, Result, MAX_INPUT};
use std::collections::BTreeMap;

/// One directional network flow, numbered by first occurrence in the capture.
#[derive(Clone, Debug)]
pub struct Flow {
    /// Zero-based index; select a flow explicitly to avoid mixing connections.
    pub index: usize,
    /// IP protocol: 6 (TCP) or 17 (UDP).
    pub protocol: u8,
    tcp: Vec<(u32, Vec<u8>)>,
    udp: Vec<Vec<u8>>,
}
impl Flow {
    /// Import a selected flow using explicit in-memory test traffic secrets.
    /// No listener, private key, trust-store change or key-file output is used.
    pub fn reference_decrypted(
        &self,
        provenance: Provenance,
        log: &crate::verify::secrets::KeyLog,
        peer_qpack_capacity: usize,
    ) -> Result<Reference> {
        let mut r = self.reference(provenance)?;
        if self.protocol == 6 {
            r.http2_frames = Some(hex::encode(crate::verify::secrets::tls13(
                &self.tcp_payload()?,
                log,
            )?));
        } else {
            r.http3 = Some(crate::verify::quic_app::streams(
                &self.udp,
                log,
                peer_qpack_capacity,
            )?);
        }
        r.fields()?;
        Ok(r)
    }

    /// Reassemble TCP payload with retransmission, wrap and overlap checks.
    pub fn tcp_payload(&self) -> Result<Vec<u8>> {
        let Some((anchor, _)) = self.tcp.first() else {
            return Err("no TCP payload".into());
        };
        let start = self
            .tcp
            .iter()
            .map(|(seq, _)| seq.wrapping_sub(*anchor) as i32 as i64)
            .min()
            .expect("nonempty");
        let mut chunks = self
            .tcp
            .iter()
            .map(|(seq, data)| {
                let offset = (seq.wrapping_sub(*anchor) as i32 as i64 - start) as usize;
                (offset, data)
            })
            .collect::<Vec<_>>();
        chunks.sort_by_key(|(offset, _)| *offset);
        let mut out = Vec::new();
        for (offset, data) in chunks {
            if offset + data.len() > MAX_INPUT {
                return Err("TCP flow exceeds limit".into());
            }
            if offset > out.len() {
                return Err("TCP payload gap".into());
            }
            let overlap = data.len().min(out.len() - offset);
            if out[offset..offset + overlap] != data[..overlap] {
                return Err("conflicting TCP overlap".into());
            }
            out.extend_from_slice(&data[overlap..]);
        }
        Ok(out)
    }

    /// Convert a selected flow to wire evidence. TLS record fragmentation is
    /// reassembled; encrypted H2 remains absent. Plaintext H2 is parsed directly.
    pub fn reference(&self, provenance: Provenance) -> Result<Reference> {
        let mut r = Reference {
            schema: 1,
            provenance,
            client_hello: None,
            http2_frames: None,
            quic_crypto: None,
            quic_transport_parameters: None,
            headers: None,
            http3: None,
            quic_initial: None,
        };
        if self.protocol == 17 {
            r.quic_crypto = Some(hex::encode(crate::verify::quic::client_crypto(&self.udp)?));
            r.quic_initial = Some(
                self.udp
                    .iter()
                    .take_while(|d| {
                        !crate::verify::retry::is_retry(d)
                            && d.first().is_some_and(|b| b & 0x80 != 0)
                    })
                    .take(2)
                    .map(hex::encode)
                    .collect(),
            );
        } else {
            let payload = self.tcp_payload()?;
            if payload.starts_with(b"PRI * HTTP/2.0") {
                r.http2_frames = Some(hex::encode(payload));
            } else {
                r.client_hello = Some(hex::encode(tls_handshake(&payload)?));
            }
        }
        r.fields()?;
        Ok(r)
    }
}
/// Parse PCAP or PCAPNG into directional flows. Supports Ethernet/VLAN, raw IP,
/// BSD loopback, Linux SLL/SLL2, IPv4/IPv6 fragments and extension headers.
/// SYN generations separate reused TCP tuples. Input limit 16 MiB; 256 flows.
pub fn read_capture(bytes: &[u8]) -> Result<Vec<Flow>> {
    if bytes.len() > MAX_INPUT {
        return Err("capture exceeds size limit".into());
    }
    let packets = if bytes.starts_with(&[10, 13, 13, 10]) {
        ng(bytes)?
    } else {
        pcap(bytes)?
    };
    let mut flows: Vec<Flow> = Vec::new();
    let mut indices = BTreeMap::new();
    let mut sessions = BTreeMap::new();
    let mut flow_sessions = Vec::new();
    let mut ips = crate::verify::ip::Reassembler::default();
    for (link, packet) in packets {
        let Some(p) = ips.packet(link, packet)? else {
            continue;
        };
        if p.protocol == 6 && p.flags & 0x12 == 2 {
            let session = sessions
                .entry(p.session.clone())
                .or_insert((p.seq, 0usize, false));
            if session.0 != p.seq || session.2 {
                session.0 = p.seq;
                session.1 += 1;
            }
            session.2 = false;
        }
        if p.protocol == 6 && p.flags & 5 != 0 {
            if let Some(session) = sessions.get_mut(&p.session) {
                session.2 = true;
            }
        }
        if p.payload.is_empty() {
            continue;
        }
        let generation = sessions.get(&p.session).map_or(0, |v| v.1);
        let key = (p.key, generation);
        let i = if let Some(i) = indices.get(&key) {
            *i
        } else {
            if flows.len() >= 256 {
                return Err("too many flows; narrow capture first".into());
            }
            let i = flows.len();
            indices.insert(key, i);
            flow_sessions.push(p.session.clone());
            flows.push(Flow {
                index: i,
                protocol: p.protocol,
                tcp: Vec::new(),
                udp: Vec::new(),
            });
            i
        };
        if p.protocol == 6 {
            flows[i].tcp.push((p.seq, p.payload));
        } else {
            if crate::verify::retry::is_retry(&p.payload) {
                for (j, flow) in flows.iter_mut().enumerate() {
                    if j != i && flow.protocol == 17 && flow_sessions[j] == p.session {
                        flow.udp.push(p.payload.clone());
                    }
                }
            }
            flows[i].udp.push(p.payload);
        }
    }
    ips.finish()?;
    Ok(flows)
}
pub(crate) fn tls_handshake(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0;
    let mut handshake = Vec::new();
    while pos < bytes.len() {
        let h = bytes.get(pos..pos + 5).ok_or("truncated TLS record")?;
        if h[0] != 22 {
            return Err("flow does not begin with a ClientHello".into());
        }
        let n = u16::from_be_bytes([h[3], h[4]]) as usize;
        pos += 5;
        handshake.extend_from_slice(bytes.get(pos..pos + n).ok_or("truncated TLS record")?);
        pos += n;
        if handshake.len() >= 4 {
            let n = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | handshake[3] as usize;
            if n > 65535 {
                return Err("ClientHello exceeds limit".into());
            }
            if handshake.len() >= n + 4 {
                return Ok(handshake[..n + 4].to_vec());
            }
        }
    }
    Err("incomplete TLS handshake".into())
}
fn u32_at(bytes: &[u8], pos: usize, le: bool) -> Result<u32> {
    let raw = bytes
        .get(pos..pos + 4)
        .ok_or("truncated capture container")?
        .try_into()
        .expect("four bytes");
    Ok(if le {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    })
}
fn u16_at(bytes: &[u8], pos: usize, le: bool) -> Result<u16> {
    let raw = bytes
        .get(pos..pos + 2)
        .ok_or("truncated capture container")?
        .try_into()
        .expect("two bytes");
    Ok(if le {
        u16::from_le_bytes(raw)
    } else {
        u16::from_be_bytes(raw)
    })
}
fn pcap(bytes: &[u8]) -> Result<Vec<(u32, &[u8])>> {
    let le = match bytes.get(..4) {
        Some([0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1]) => true,
        Some([0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d]) => false,
        _ => return Err("unknown capture magic".into()),
    };
    if u16_at(bytes, 4, le)? != 2 || u16_at(bytes, 6, le)? != 4 {
        return Err("unsupported PCAP version".into());
    }
    let snap = u32_at(bytes, 16, le)? as usize;
    let link = u32_at(bytes, 20, le)? & 0xffff;
    let mut out = Vec::new();
    let mut pos = 24;
    while pos < bytes.len() {
        let n = u32_at(bytes, pos + 8, le)? as usize;
        let original = u32_at(bytes, pos + 12, le)? as usize;
        pos += 16;
        if n > snap || n > original {
            return Err("invalid PCAP packet length".into());
        }
        if n < original {
            return Err("snaplen truncated packet".into());
        }
        out.push((
            link,
            bytes.get(pos..pos + n).ok_or("truncated PCAP packet")?,
        ));
        pos += n;
    }
    Ok(out)
}
fn ng(bytes: &[u8]) -> Result<Vec<(u32, &[u8])>> {
    let mut pos = 0;
    let mut le = true;
    let mut interfaces = Vec::new();
    let mut out = Vec::new();
    while pos < bytes.len() {
        let section = bytes.get(pos..pos + 4) == Some(&[10, 13, 13, 10]);
        if section {
            le = match bytes.get(pos + 8..pos + 12) {
                Some([0x4d, 0x3c, 0x2b, 0x1a]) => true,
                Some([0x1a, 0x2b, 0x3c, 0x4d]) => false,
                _ => return Err("invalid PCAPNG byte order".into()),
            };
            interfaces.clear();
        }
        let kind = u32_at(bytes, pos, le)?;
        let n = u32_at(bytes, pos + 4, le)? as usize;
        if n < 12 || !n.is_multiple_of(4) {
            return Err("invalid PCAPNG block length".into());
        }
        let block = bytes.get(pos..pos + n).ok_or("truncated PCAPNG block")?;
        if u32_at(block, n - 4, le)? as usize != n {
            return Err("PCAPNG trailing length mismatch".into());
        }
        match kind {
            0x0a0d0d0a => {
                if n < 28 || u16_at(block, 12, le)? != 1 {
                    return Err("unsupported PCAPNG section".into());
                }
            }
            1 => {
                if n < 20 {
                    return Err("short interface block".into());
                }
                interfaces.push((
                    u16_at(block, 8, le)? as u32,
                    u32_at(block, 12, le)? as usize,
                ));
            }
            6 => {
                if n < 32 {
                    return Err("short enhanced packet".into());
                }
                let i = u32_at(block, 8, le)? as usize;
                let (link, snap) = *interfaces.get(i).ok_or("unknown capture interface")?;
                let cap = u32_at(block, 20, le)? as usize;
                let orig = u32_at(block, 24, le)? as usize;
                if cap != orig || snap != 0 && cap > snap {
                    return Err("snaplen truncated/invalid packet".into());
                }
                out.push((
                    link,
                    block
                        .get(28..28 + cap)
                        .filter(|_| 28 + cap <= n - 4)
                        .ok_or("truncated enhanced packet")?,
                ));
            }
            3 => {
                if n < 16 {
                    return Err("short simple packet".into());
                }
                let (link, snap) = *interfaces
                    .first()
                    .ok_or("simple packet without interface")?;
                let orig = u32_at(block, 8, le)? as usize;
                if snap != 0 && orig > snap {
                    return Err("snaplen truncated simple packet".into());
                }
                out.push((
                    link,
                    block
                        .get(12..12 + orig)
                        .filter(|_| 12 + orig <= n - 4)
                        .ok_or("truncated simple packet")?,
                ));
            }
            2 => {
                return Err("obsolete PCAPNG Packet Block unsupported; use enhanced packets".into())
            }
            _ => {}
        }
        pos += n;
    }
    Ok(out)
}
