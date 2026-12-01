#![cfg(feature = "capture")]
mod common;
use common::{packet, pcap};
use frivane_browser_profile::verify::capture;
fn fragment(packet: &[u8], offset: usize, n: usize, more: bool) -> Vec<u8> {
    let mut out = packet[..20].to_vec();
    out.extend(&packet[20 + offset..20 + offset + n]);
    let len = out.len() as u16;
    out[2..4].copy_from_slice(&len.to_be_bytes());
    out[4..6].copy_from_slice(&10u16.to_be_bytes());
    let bits = (offset / 8) as u16 | if more { 0x2000 } else { 0 };
    out[6..8].copy_from_slice(&bits.to_be_bytes());
    out
}
#[test]
fn ipv4_fragments_reorder_and_overlap_mutation() {
    let full = packet(b"abcdefghijklmno", 100, 6);
    let first = fragment(&full, 0, 24, true);
    let last = fragment(&full, 24, 11, false);
    let flows = capture::read_capture(&pcap(&[last.clone(), first.clone()], true)).unwrap();
    assert_eq!(flows[0].tcp_payload().unwrap(), b"abcdefghijklmno");
    assert!(capture::read_capture(&pcap(std::slice::from_ref(&last), true)).is_err());
    let mut bad = first.clone();
    bad[24] ^= 1;
    assert!(capture::read_capture(&pcap(&[first, bad, last], true)).is_err());
}
fn ipv6(payload: &[u8], next: u8) -> Vec<u8> {
    let mut ip = vec![0; 40];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    ip[6] = next;
    ip[8..24].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    ip[24..40].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    ip.extend(payload);
    ip
}
#[test]
fn ipv6_extension_chain_and_fragment_reassembly_mutations() {
    let tcp = packet(b"ipv6-body", 1, 6)[20..].to_vec();
    let mut ext = vec![60, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0];
    ext.extend(&tcp);
    let flows = capture::read_capture(&pcap(&[ipv6(&ext, 0)], true)).unwrap();
    assert_eq!(flows[0].tcp_payload().unwrap(), b"ipv6-body");
    let mut one = vec![6, 0, 0, 1, 0, 0, 0, 9];
    one.extend(&tcp[..24]);
    let mut two = vec![6, 0, 0, 24, 0, 0, 0, 9];
    two.extend(&tcp[24..]);
    assert_eq!(
        capture::read_capture(&pcap(&[ipv6(&two, 44), ipv6(&one, 44)], true)).unwrap()[0]
            .tcp_payload()
            .unwrap(),
        b"ipv6-body"
    );
    assert!(capture::read_capture(&pcap(&[ipv6(&one, 44), ipv6(&one, 44)], true)).is_err());
    one[3] = 3;
    assert!(capture::read_capture(&pcap(&[ipv6(&one, 44)], true)).is_err());
    ext[1] = 255;
    assert!(capture::read_capture(&pcap(&[ipv6(&ext, 0)], true)).is_err());
}
#[test]
fn reused_tcp_tuple_has_separate_syn_generations() {
    let mut syn1 = packet(&[], 99, 6);
    syn1[33] = 2;
    let mut syn2 = packet(&[], 999, 6);
    syn2[33] = 2;
    let flows = capture::read_capture(&pcap(
        &[
            syn1.clone(),
            packet(b"first", 100, 6),
            syn1,
            syn2,
            packet(b"second", 1000, 6),
        ],
        true,
    ))
    .unwrap();
    assert_eq!(flows.len(), 2);
    assert_eq!(flows[0].tcp_payload().unwrap(), b"first");
    assert_eq!(flows[1].tcp_payload().unwrap(), b"second");
}

#[test]
fn fin_then_same_initial_sequence_starts_a_new_session() {
    let mut syn = packet(&[], 9, 6);
    syn[33] = 2;
    let mut fin = packet(&[], 15, 6);
    fin[33] = 0x11;
    let flows = capture::read_capture(&pcap(
        &[
            syn.clone(),
            packet(b"first", 10, 6),
            fin,
            syn,
            packet(b"other", 10, 6),
        ],
        true,
    ))
    .unwrap();
    assert_eq!(flows.len(), 2);
    assert_eq!(flows[1].tcp_payload().unwrap(), b"other");
}
