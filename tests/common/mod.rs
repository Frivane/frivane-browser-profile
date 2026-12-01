#![allow(dead_code)]
pub fn packet(payload: &[u8], seq: u32, protocol: u8) -> Vec<u8> {
    let n = if protocol == 6 { 20 } else { 8 };
    let mut out = vec![0u8; 20 + n];
    out[0] = 0x45;
    out[9] = protocol;
    out[2..4].copy_from_slice(&((20 + n + payload.len()) as u16).to_be_bytes());
    // Documentation ranges, never a capture endpoint.
    out[12..20].copy_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2]);
    out[20..24].copy_from_slice(&[0xc0, 0x00, 0x01, 0xbb]);
    if protocol == 6 {
        out[24..28].copy_from_slice(&seq.to_be_bytes());
        out[32] = 0x50;
        out[33] = 0x18;
    } else {
        out[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}
pub fn pcap(packets: &[Vec<u8>], le: bool) -> Vec<u8> {
    let n = |x: u32| if le { x.to_le_bytes() } else { x.to_be_bytes() };
    let mut out = n(0xa1b2c3d4).to_vec();
    out.extend(if le { [2, 0, 4, 0] } else { [0, 2, 0, 4] });
    out.extend([0; 8]);
    out.extend(n(65535));
    out.extend(n(101));
    for p in packets {
        out.extend([0; 8]);
        out.extend(n(p.len() as u32));
        out.extend(n(p.len() as u32));
        out.extend(p);
    }
    out
}
fn block(kind: u32, body: &[u8], le: bool) -> Vec<u8> {
    let n = |x: u32| if le { x.to_le_bytes() } else { x.to_be_bytes() };
    let mut body = body.to_vec();
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    let len = (body.len() + 12) as u32;
    let mut out = n(kind).to_vec();
    out.extend(n(len));
    out.extend(body);
    out.extend(n(len));
    out
}
pub fn ng(packets: &[Vec<u8>], le: bool) -> Vec<u8> {
    let n = |x: u32| if le { x.to_le_bytes() } else { x.to_be_bytes() };
    let mut sh = n(0x1a2b3c4d).to_vec();
    sh.extend(if le { [1, 0, 0, 0] } else { [0, 1, 0, 0] });
    sh.extend([255; 8]);
    let mut out = block(0x0a0d0d0a, &sh, le);
    let mut idb = if le {
        vec![101, 0, 0, 0]
    } else {
        vec![0, 101, 0, 0]
    };
    idb.extend(n(65535));
    out.extend(block(1, &idb, le));
    for p in packets {
        let mut epb = vec![0; 12];
        epb.extend(n(p.len() as u32));
        epb.extend(n(p.len() as u32));
        epb.extend(p);
        out.extend(block(6, &epb, le));
    }
    out
}
