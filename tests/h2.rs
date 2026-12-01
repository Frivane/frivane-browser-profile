#![cfg(feature = "verify")]
use frivane_browser_profile::verify::h2;
fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, body: &[u8]) {
    let n = (body.len() as u32).to_be_bytes();
    out.extend_from_slice(&n[1..]);
    out.extend([kind, flags]);
    out.extend(stream.to_be_bytes());
    out.extend(body);
}
fn prefix() -> Vec<u8> {
    let mut b = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    frame(&mut b, 4, 0, 0, &[0, 1, 0, 1, 0, 0]);
    b
}
#[test]
fn hpack_first_request_and_continuation_decode_in_wire_order() {
    let mut b = prefix();
    frame(&mut b, 1, 0x20, 1, &[0x80, 0, 0, 0, 219, 0x82, 0x87]);
    frame(
        &mut b,
        9,
        4,
        1,
        &[
            0x84, 0x01, 0x0f, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'i', b'n', b'v',
            b'a', b'l', b'i', b'd',
        ],
    );
    let p = h2::parse(&b).unwrap();
    assert_eq!(p.headers_priority, Some((true, 0, 219)));
    assert_eq!(
        p.headers.unwrap().pseudo,
        vec![":method", ":scheme", ":path", ":authority"]
    );
}
#[test]
fn invalid_settings_padding_and_interleaved_continuation_fail_closed() {
    let mut b = prefix();
    frame(&mut b, 1, 8, 1, &[20, 0x82]);
    assert!(h2::parse(&b).is_err());
    let mut b = prefix();
    frame(&mut b, 1, 0, 1, &[0x82]);
    frame(&mut b, 6, 0, 0, &[0; 8]);
    assert!(h2::parse(&b).is_err());
    let mut b = prefix();
    frame(&mut b, 8, 0, 0, &[0; 4]);
    assert!(h2::parse(&b).is_err());
    for end in 0..b.len() {
        let _ = h2::parse(&b[..end]);
    }
}
