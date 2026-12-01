#![cfg(feature = "capture")]
//! Bounded deterministic mutation/random-input fuzz campaign; no stored secrets.
mod common;
use frivane_browser_profile::verify::{
    capture,
    h3::{self, Http3, Stream},
    qpack, quic, retry,
    secrets::{self, KeyLog},
    Reference,
};
#[test]
#[ignore = "short fuzz campaign, run explicitly in isolated release gate"]
fn parser_mutation_fuzz_campaign() {
    let tcp = Reference::from_json(include_bytes!("fixtures/chrome157-tcp.json")).unwrap();
    let tls = hex::decode(tcp.client_hello.unwrap()).unwrap();
    let initial = hex::decode(include_str!("fixtures/rfc9001-client-initial.hex").trim()).unwrap();
    let random = vec![0x31; 32];
    let mut secret = vec![0; 32];
    getrandom::getrandom(&mut secret).unwrap();
    let log = KeyLog::parse(&format!(
        "CLIENT_TRAFFIC_SECRET_0 {} {}",
        hex::encode(&random),
        hex::encode(&secret)
    ))
    .unwrap();
    let pcap = common::pcap(&[common::packet(&tls, 1, 6)], true);
    let h2 = hex::decode(
        Reference::from_json(include_bytes!("fixtures/chrome157-h2.json"))
            .unwrap()
            .http2_frames
            .unwrap(),
    )
    .unwrap();
    let mut ip6 = vec![0u8; 40];
    ip6[0] = 0x60;
    ip6[6] = 0;
    let mut extension = vec![44, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 1];
    extension.extend(common::packet(b"extension", 1, 6).into_iter().skip(20));
    ip6[4..6].copy_from_slice(&(extension.len() as u16).to_be_bytes());
    ip6.extend(extension);
    let ipv6 = common::pcap(&[ip6], true);
    let seeds = [
        vec![],
        vec![255; 64],
        hex::decode("0000d1d7c1").unwrap(),
        hex::decode("0200d1d7c180").unwrap(),
        initial,
        tls,
        pcap,
        h2,
        ipv6,
    ];
    let mut state = 0x6a09e667f3bcc909u64;
    let mut rng = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for i in 0..20000 {
        let mut bytes = if i % 3 == 0 {
            let n = (rng() % 2048) as usize;
            (0..n).map(|_| rng() as u8).collect::<Vec<_>>()
        } else {
            seeds[i % seeds.len()].clone()
        };
        if !bytes.is_empty() {
            let at = (rng() as usize) % bytes.len();
            bytes[at] ^= 1 << ((rng() % 8) as u8);
            if i % 7 == 0 {
                bytes.truncate(at);
            }
        }
        let _ = qpack::decode(&bytes, &bytes, 128);
        let _ = qpack::decode(
            &bytes,
            &hex::decode("3f6146782d7465737403796573").unwrap(),
            128,
        );
        let _ = frivane_browser_profile::verify::h2_requests::parse(&bytes);
        let _ = frivane_browser_profile::verify::h2::parse(&bytes);
        let _ = h3::parse(&Http3 {
            peer_max_table_capacity: 128,
            streams: vec![
                Stream {
                    id: 2,
                    data: hex::encode(&bytes),
                },
                Stream {
                    id: 0,
                    data: hex::encode(&bytes),
                },
            ],
        });
        let _ = capture::read_capture(&bytes);
        let _ = quic::client_crypto(std::slice::from_ref(&bytes));
        let _ = retry::validate(&bytes, b"original", b"client");
        let _ = secrets::tls13(&bytes, &log);
        let _ = KeyLog::parse(&String::from_utf8_lossy(&bytes));
    }
    println!("FUZZ_SMOKE cases=20000 parser_calls=200000 seed=6a09e667f3bcc909");
}
