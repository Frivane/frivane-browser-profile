#![cfg(feature = "capture")]
mod common;
#[path = "support/crypto.rs"]
mod crypto;
use crypto::*;
use frivane_browser_profile::verify::{
    capture, h3, quic, quic_app, retry,
    secrets::{self, KeyLog},
    verify, Expectation, Reference,
};
use std::collections::BTreeMap;
fn base() -> Reference {
    Reference::from_json(include_bytes!("fixtures/chrome157-tcp.json")).unwrap()
}
fn log(random: &[u8], app: &[u8], hs: &[u8]) -> KeyLog {
    KeyLog::parse(&format!(
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\nCLIENT_TRAFFIC_SECRET_0 {} {}\n",
        hex::encode(random),
        hex::encode(hs),
        hex::encode(random),
        hex::encode(app)
    ))
    .unwrap()
}
fn expectation(r: &Reference) -> Expectation {
    Expectation {
        schema: 1,
        profile_id: "synthetic-parser-test".into(),
        fields: r.fields().unwrap(),
        rules: BTreeMap::new(),
        origins: BTreeMap::new(),
        notes: vec![],
    }
}
fn tls_record(secret: &[u8], suite: u8, pn: u64, kind: u8, plain: &[u8]) -> Vec<u8> {
    let mut body = plain.to_vec();
    body.push(kind);
    body.extend([0; 8]);
    let mut head = vec![23, 3, 3];
    head.extend(((body.len() + 16) as u16).to_be_bytes());
    head.extend(encrypt(secret, suite, "", pn, &head, &body));
    head
}
#[test]
fn tls13_keylog_decrypts_h2_from_pcap_all_suites_with_separate_epochs() {
    let h2 = hex::decode(base_h2().http2_frames.unwrap()).unwrap();
    for suite in 0..3 {
        let app = random(if suite == 1 { 48 } else { 32 });
        let hs = random(app.len());
        let mut hello = hex::decode(base().client_hello.unwrap()).unwrap();
        hello[11..43].copy_from_slice(&random(32));
        let keys = log(&hello[11..43], &app, &hs);
        let mut tls = hello.clone();
        tls.extend(tls_record(&hs, suite, 0, 22, &[20, 0, 0, 0]));
        tls.extend(tls_record(&app, suite, 0, 23, &h2[..20]));
        tls.extend(tls_record(&app, suite, 1, 23, &h2[20..]));
        assert_eq!(secrets::tls13(&tls, &keys).unwrap(), h2);
        let pcap = common::pcap(&[common::packet(&tls, 10, 6)], true);
        let r = capture::read_capture(&pcap).unwrap()[0]
            .reference_decrypted(base().provenance, &keys, 0)
            .unwrap();
        let e = expectation(&r);
        assert!(verify(&e, &r).unwrap().complete_match());
        let mut mutant = r.clone();
        let mut b = hex::decode(mutant.http2_frames.take().unwrap()).unwrap();
        b[38] ^= 1;
        mutant.http2_frames = Some(hex::encode(b));
        assert!(verify(&e, &mutant).unwrap().has_mismatch());
        let last = tls.len() - 1;
        tls[last] ^= 1;
        assert!(secrets::tls13(&tls, &keys).is_err());
        assert!(secrets::tls13(&hello, &keys).is_err());
    }
}
fn base_h2() -> Reference {
    Reference::from_json(include_bytes!("fixtures/chrome157-h2.json")).unwrap()
}
#[test]
fn quic_keylog_decrypts_h3_retry_cid_rotation_and_mutations_all_suites() {
    let original = hex::decode(include_str!("fixtures/rfc9001-client-initial.hex").trim()).unwrap();
    let hello = quic::client_crypto(&[original]).unwrap();
    for v2 in [false, true] {
        for suite in 0..3 {
            let secret = random(if suite == 1 { 48 } else { 32 });
            let keys = log(&hello[6..38], &secret, &random(secret.len()));
            let first = initial(&hello, b"original", b"cli", &[], v2);
            let retried = retry(b"original", b"cli", b"new-dcid", b"token", v2);
            assert_eq!(
                retry::validate(&retried, b"original", b"cli").unwrap(),
                (b"new-dcid".to_vec(), b"token".to_vec())
            );
            let after = initial(&hello, b"new-dcid", b"cli", b"token", v2);
            let control = hex::decode("00040401000700").unwrap();
            let request = hex::decode("01050000d1d7c1").unwrap();
            let mut datagrams = vec![
                first,
                retried,
                after,
                app(&secret, suite, b"server-cid", 0, &stream(2, &control), v2),
                app(&secret, suite, b"rotated", 1, &stream(0, &request), v2),
            ];
            let streams = quic_app::streams(&datagrams, &keys, 0).unwrap();
            assert_eq!(h3::parse(&streams).unwrap().headers.method, "GET");
            let cap = common::pcap(
                &datagrams
                    .iter()
                    .map(|d| common::packet(d, 0, 17))
                    .collect::<Vec<_>>(),
                true,
            );
            let r = capture::read_capture(&cap).unwrap()[0]
                .reference_decrypted(base().provenance, &keys, 0)
                .unwrap();
            let e = expectation(&r);
            assert!(verify(&e, &r).unwrap().complete_match());
            let mut mutant = r.clone();
            mutant
                .http3
                .as_mut()
                .unwrap()
                .streams
                .iter_mut()
                .find(|s| s.id == 2)
                .unwrap()
                .data = "00040401010700".into();
            assert!(verify(&e, &mutant).unwrap().has_mismatch());
            datagrams[1][10] ^= 1;
            assert!(quic::client_crypto(&datagrams).is_err());
            datagrams[1][10] ^= 1;
            let end = datagrams[4].len() - 1;
            datagrams[4][end] ^= 1;
            assert!(quic_app::streams(&datagrams, &keys, 0).is_err());
        }
    }
}
#[test]
fn keylog_conflicts_and_empty_evidence_never_pass() {
    assert!(KeyLog::parse("").is_err());
    assert!(KeyLog::parse("CLIENT_TRAFFIC_SECRET_0 bad bad").is_err());
    let random = hex::encode(random(32));
    let a = hex::encode(random_bytes());
    let b = hex::encode(random_bytes());
    assert!(KeyLog::parse(&format!(
        "CLIENT_TRAFFIC_SECRET_0 {random} {a}\nCLIENT_TRAFFIC_SECRET_0 {random} {b}"
    ))
    .is_err());
    let mut r = base();
    let e = expectation(&r);
    r.client_hello = None;
    assert!(verify(&e, &r).is_err());
}
fn random_bytes() -> Vec<u8> {
    random(32)
}
