#![cfg(feature = "capture")]
use frivane_browser_profile::verify::{capture, quic, Reference};
fn provenance() -> frivane_browser_profile::verify::Provenance {
    Reference::from_json(include_bytes!("fixtures/chrome157-tcp.json"))
        .unwrap()
        .provenance
}
mod common;
use common::{ng, packet, pcap};
#[test]
fn pcap_and_pcapng_both_byte_orders_reassemble_reordered_and_retransmitted_tcp() {
    let r = Reference::from_json(include_bytes!("fixtures/chrome157-tcp.json")).unwrap();
    let bytes = hex::decode(r.client_hello.unwrap()).unwrap();
    let packets = vec![
        packet(&bytes[700..], u32::MAX - 1000 + 700, 6),
        packet(&bytes[..700], u32::MAX - 1000, 6),
        packet(&bytes[..700], u32::MAX - 1000, 6),
    ];
    for container in [
        pcap(&packets, true),
        pcap(&packets, false),
        ng(&packets, true),
        ng(&packets, false),
    ] {
        let flows = capture::read_capture(&container).unwrap();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].tcp_payload().unwrap(), bytes);
        assert_eq!(
            flows[0].reference(provenance()).unwrap().fields().unwrap()["tls.ja4"],
            serde_json::json!("t13i1517h2_8daaf6152771_4980c97edce0")
        );
    }
}
#[test]
fn conflicting_overlap_gaps_and_truncated_containers_are_refused() {
    let conflict = pcap(&[packet(b"hello", 100, 6), packet(b"wrong", 100, 6)], true);
    assert!(capture::read_capture(&conflict).unwrap()[0]
        .tcp_payload()
        .is_err());
    let gap = pcap(&[packet(b"abc", 100, 6), packet(b"def", 104, 6)], true);
    assert!(capture::read_capture(&gap).unwrap()[0]
        .tcp_payload()
        .is_err());
    let container = ng(&[packet(b"hello", 100, 6)], true);
    for end in 0..container.len() {
        let _ = capture::read_capture(&container[..end]);
    }
    let mut bad = container;
    let end = bad.len() - 1;
    bad[end] ^= 1;
    assert!(capture::read_capture(&bad).is_err());
}
#[test]
fn rfc9001_initial_known_answer_authentication_and_pcap_import() {
    let packet_bytes =
        hex::decode(include_str!("fixtures/rfc9001-client-initial.hex").trim()).unwrap();
    let crypto = quic::client_crypto(std::slice::from_ref(&packet_bytes)).unwrap();
    assert_eq!(crypto.len(), 241);
    assert_eq!(&crypto[..4], &[1, 0, 0, 237]);
    assert!(frivane_browser_profile::fingerprint::wire::client_hello(
        &crypto,
        frivane_browser_profile::fingerprint::family::Transport::Quic
    )
    .is_some());
    let flows = capture::read_capture(&pcap(&[packet(&packet_bytes, 0, 17)], true)).unwrap();
    let imported = flows[0].reference(provenance()).unwrap();
    assert_eq!(hex::decode(imported.quic_crypto.unwrap()).unwrap(), crypto);
    let mut bad = packet_bytes;
    bad[100] ^= 1;
    assert!(quic::client_crypto(&[bad]).is_err());
}
#[test]
fn transport_integer_lengths_duplicates_and_grease_are_strict() {
    assert_eq!(
        quic::transport_parameters(&[4, 2, 0x40, 0x64]).unwrap(),
        vec![(4, vec![0x40, 0x64])]
    );
    assert!(quic::transport_parameters(&[4, 1, 1, 4, 1, 2]).is_err());
    assert!(quic::transport_parameters(&[4, 5, 1]).is_err());
    assert!(quic::is_grease_parameter(27));
    assert!(quic::is_grease_parameter(58));
    assert!(!quic::is_grease_parameter(59));
    assert!(quic::is_reserved_parameter(0xff02de1a));
    assert!(!quic::is_grease_parameter(0xff02de1a));
}

#[test]
fn rfc9369_v2_initial_known_answer() {
    let bytes = hex::decode(include_str!("fixtures/rfc9369-client-initial.hex").trim()).unwrap();
    let crypto = quic::client_crypto(&[bytes]).unwrap();
    assert_eq!(crypto.len(), 241);
    assert!(frivane_browser_profile::fingerprint::wire::client_hello(
        &crypto,
        frivane_browser_profile::fingerprint::family::Transport::Quic
    )
    .is_some());
}
