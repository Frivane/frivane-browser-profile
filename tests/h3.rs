#![cfg(feature = "verify")]
use frivane_browser_profile::verify::{
    h3::{self, Http3, Stream},
    qpack, verify, Expectation, Reference, Status,
};
use std::collections::BTreeMap;
fn reference() -> Reference {
    let mut r = Reference::from_json(include_bytes!("fixtures/chrome157-tcp.json")).unwrap();
    r.client_hello = None;
    r.http3 = Some(Http3 {
        peer_max_table_capacity: 0,
        streams: vec![
            Stream {
                id: 2,
                data: "00040401000700".into(),
            },
            Stream {
                id: 0,
                data: "01050000d1d7c1".into(),
            },
        ],
    });
    r
}
#[test]
fn h3_settings_and_qpack_pseudo_order_mutations_are_visible() {
    let r = reference();
    let parsed = h3::parse(r.http3.as_ref().unwrap()).unwrap();
    assert_eq!(parsed.settings, vec![(1, 0), (7, 0)]);
    assert_eq!(parsed.headers.pseudo, vec![":method", ":scheme", ":path"]);
    let e = Expectation {
        schema: 1,
        profile_id: "synthetic-h3-parser-oracle".into(),
        fields: r.fields().unwrap(),
        rules: BTreeMap::new(),
        origins: BTreeMap::new(),
        notes: vec![],
    };
    assert!(verify(&e, &r).unwrap().complete_match());
    for (stream, data, field) in [
        (0, "00040401010700", "http3.settings"),
        (1, "01050000d1c1d7", "http.pseudo_order"),
        (1, "01050000d4d7c1", "http.method"),
    ] {
        let mut mutant = r.clone();
        mutant.http3.as_mut().unwrap().streams[stream].data = data.into();
        let report = verify(&e, &mutant).unwrap();
        assert!(report.has_mismatch());
        assert_eq!(
            report
                .fields
                .iter()
                .find(|f| f.field == field)
                .unwrap()
                .status,
            Status::Mismatch
        );
    }
    let mut empty = r;
    empty.http3 = None;
    assert!(empty.fields().is_err());
    assert!(verify(&e, &empty).is_err());
}
#[test]
fn qpack_dynamic_relative_postbase_literal_duplicate_and_huffman() {
    // Capacity 128, insert literal x-test: yes. RIC=1, Base=1.
    let encoder = hex::decode("3f6146782d7465737403796573").unwrap();
    let mut block = hex::decode("0200d1d7c180").unwrap();
    let headers = qpack::decode(&block, &encoder, 128).unwrap();
    assert_eq!(headers.ordinary, vec![("x-test".into(), "yes".into())]);
    assert!(qpack::decode(&block, &[], 128).is_err());
    assert!(qpack::decode(&block, &encoder, 0).is_err());
    block = hex::decode("0280d1d7c110").unwrap(); // negative Base=0, post-base index 0
    assert_eq!(
        qpack::decode(&block, &encoder, 128).unwrap().ordinary,
        headers.ordinary
    );
    // RFC 9204 B.1 literal with a static name reference and Huffman value.
    let b = hex::decode("0000d1d7c15f508cf1e3c2e5f23a6ba0ab90f4ff").unwrap();
    assert_eq!(
        qpack::decode(&b, &[], 0).unwrap().ordinary[0].1,
        "www.example.com"
    );
    for end in 0..encoder.len() {
        let _ = qpack::decode(&block, &encoder[..end], 128);
    }
    assert!(qpack::decode(&[255; 64], &[], 0).is_err());
    assert!(qpack::decode(&hex::decode("0000d1d7c1d1").unwrap(), &[], 0).is_err());
}
#[test]
fn malformed_h3_never_becomes_an_empty_success() {
    for data in [
        "",
        "00",
        "000400",
        "00040401000100",
        "0004020200",
        "0004030100",
    ] {
        let input = Http3 {
            peer_max_table_capacity: 0,
            streams: vec![Stream {
                id: 2,
                data: data.into(),
            }],
        };
        assert!(h3::parse(&input).is_err());
    }
    let mut r = reference();
    let input = r.http3.as_mut().unwrap();
    input.streams.push(input.streams[0].clone());
    assert!(h3::parse(input).is_err());
}

#[test]
fn an_empty_explicit_header_reference_is_not_protocol_evidence() {
    let mut r = reference();
    r.http3 = None;
    r.headers = Some(frivane_browser_profile::verify::Headers {
        method: "GET".into(),
        version: "3".into(),
        pseudo: vec![],
        ordinary: vec![],
    });
    assert!(r.fields().is_err());
}
