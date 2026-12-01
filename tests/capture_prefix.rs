#![cfg(feature = "capture")]
use frivane_browser_profile::verify::Reference;

fn fragmented() -> Reference {
    serde_json::from_str(include_str!(
        "fixtures/lines/captures-firefox-137.0.2-macos-stable-quic-name-run-1-q0.json"
    ))
    .unwrap()
}

#[test]
fn observed_initial_prefix_includes_the_third_fragment_and_authenticates_it() {
    let reference = fragmented();
    assert_eq!(reference.quic_initial.as_ref().unwrap().len(), 3);
    assert_eq!(
        reference.fields().unwrap()["quic.initial.first_flight"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let mut altered = reference.clone();
    let datagram = &mut altered.quic_initial.as_mut().unwrap()[2];
    let mut bytes = hex::decode(&*datagram).unwrap();
    bytes[80] ^= 1;
    *datagram = hex::encode(bytes);
    assert!(
        altered.fields().is_err(),
        "third Initial ciphertext was not authenticated"
    );
}

#[test]
fn third_fragment_must_agree_with_the_separately_retained_crypto_stream() {
    let mut altered = fragmented();
    let crypto = altered.quic_crypto.as_mut().unwrap();
    let mut bytes = hex::decode(&*crypto).unwrap();
    bytes[1500] ^= 1;
    *crypto = hex::encode(bytes);
    assert!(
        altered.fields().is_err(),
        "third CRYPTO fragment was not checked against raw Initial"
    );
}

fn draft29() -> Reference {
    serde_json::from_str(include_str!(
        "fixtures/lines/captures-opera-75.0.3969.250-macos-stable-draft29-r4-quic-name-run-1-q0.json"
    )).unwrap()
}

#[test]
fn measured_draft_initials_authenticate_payload_and_version_specific_keys() {
    let draft27: Reference = serde_json::from_str(include_str!(
        "fixtures/lines/captures-opera-69.0.3686.77-linux-stable-draft27-r5-quic-name-run-1-q0.json"
    ))
    .unwrap();
    for (version, reference) in [(0xff00001du32, draft29()), (0xff00001b, draft27)] {
        let fields = reference.fields().unwrap();
        assert_eq!(fields["quic.initial.first_flight"][0]["version"], version);
        let original = hex::decode(&reference.quic_initial.as_ref().unwrap()[0]).unwrap();
        for changed in [
            1u32,
            0xff00001c,
            if version == 0xff00001b {
                0xff00001d
            } else {
                0xff00001b
            },
        ] {
            let mut altered = reference.clone();
            let mut bytes = original.clone();
            bytes[1..5].copy_from_slice(&changed.to_be_bytes());
            altered.quic_initial.as_mut().unwrap()[0] = hex::encode(bytes);
            assert!(
                altered.fields().is_err(),
                "draft29 accepted another version's keys"
            );
        }
        let mut altered = reference.clone();
        let mut bytes = original;
        bytes[80] ^= 1;
        altered.quic_initial.as_mut().unwrap()[0] = hex::encode(&bytes);
        assert!(
            altered.fields().is_err(),
            "draft29 ciphertext was not authenticated"
        );
        altered.quic_initial.as_mut().unwrap()[0] = hex::encode(&bytes[..32]);
        assert!(
            altered.fields().is_err(),
            "truncated draft29 Initial accepted"
        );
    }
}

#[test]
fn crypto_reference_rejects_ambiguous_standard_and_draft_transport_extensions() {
    let mut reference = draft29();
    reference.quic_initial = None;
    let mut bytes = hex::decode(reference.quic_crypto.as_ref().unwrap()).unwrap();
    let mut pos = 4 + 2 + 32;
    pos += 1 + usize::from(bytes[pos]);
    let cipher_len = usize::from(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
    pos += 2 + cipher_len;
    pos += 1 + usize::from(bytes[pos]);
    let length_at = pos;
    let length = usize::from(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
    pos += 2;
    assert_eq!(pos + length, bytes.len());
    let mut duplicate = None;
    while pos < bytes.len() {
        let id = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let len = usize::from(u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]));
        if id == 0xffa5 {
            duplicate = Some(bytes[pos + 4..pos + 4 + len].to_vec());
        }
        pos += 4 + len;
    }
    let duplicate = duplicate.unwrap();
    bytes.extend_from_slice(&57u16.to_be_bytes());
    bytes.extend_from_slice(&(duplicate.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&duplicate);
    bytes[length_at..length_at + 2]
        .copy_from_slice(&((length + 4 + duplicate.len()) as u16).to_be_bytes());
    let hello_len = (bytes.len() - 4) as u32;
    bytes[1..4].copy_from_slice(&hello_len.to_be_bytes()[1..]);
    reference.quic_crypto = Some(hex::encode(bytes));
    assert!(reference
        .fields()
        .unwrap_err()
        .to_string()
        .contains("ambiguous QUIC transport extensions"));
}
