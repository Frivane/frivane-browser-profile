#![allow(dead_code)]
use aes::{
    cipher::{BlockEncrypt, KeyInit},
    Aes128, Aes256,
};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes128Gcm, Aes256Gcm, Nonce,
};
use chacha20::{
    cipher::{KeyIvInit, StreamCipher, StreamCipherSeek},
    ChaCha20,
};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::{Sha256, Sha384};
pub fn random(n: usize) -> Vec<u8> {
    let mut v = vec![0; n];
    getrandom::getrandom(&mut v).unwrap();
    v
}
pub fn expand(secret: &[u8], label: &str, n: usize) -> Vec<u8> {
    let label = format!("tls13 {label}");
    let mut info = (n as u16).to_be_bytes().to_vec();
    info.push(label.len() as u8);
    info.extend(label.as_bytes());
    info.push(0);
    let mut out = vec![0; n];
    if secret.len() == 48 {
        Hkdf::<Sha384>::from_prk(secret)
            .unwrap()
            .expand(&info, &mut out)
            .unwrap();
    } else {
        Hkdf::<Sha256>::from_prk(secret)
            .unwrap()
            .expand(&info, &mut out)
            .unwrap();
    }
    out
}
pub fn encrypt(
    secret: &[u8],
    suite: u8,
    prefix: &str,
    pn: u64,
    aad: &[u8],
    body: &[u8],
) -> Vec<u8> {
    let label = |s: &str| {
        if prefix.is_empty() {
            s.to_string()
        } else {
            format!("{prefix} {s}")
        }
    };
    let key = expand(secret, &label("key"), if suite == 0 { 16 } else { 32 });
    let mut iv = expand(secret, &label("iv"), 12);
    for (a, b) in iv[4..].iter_mut().zip(pn.to_be_bytes()) {
        *a ^= b;
    }
    let p = Payload { msg: body, aad };
    match suite {
        0 => Aes128Gcm::new_from_slice(&key)
            .unwrap()
            .encrypt(Nonce::from_slice(&iv), p)
            .unwrap(),
        1 => Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .encrypt(Nonce::from_slice(&iv), p)
            .unwrap(),
        _ => ChaCha20Poly1305::new_from_slice(&key)
            .unwrap()
            .encrypt(Nonce::from_slice(&iv), p)
            .unwrap(),
    }
}
fn protect(secret: &[u8], suite: u8, prefix: &str, p: usize, bytes: &mut [u8], long: bool) {
    let hp = expand(
        secret,
        &format!("{prefix} hp"),
        if suite == 0 { 16 } else { 32 },
    );
    let sample = &bytes[p + 4..p + 20];
    let mut mask = [0; 5];
    if suite == 2 {
        let mut c = ChaCha20::new_from_slices(&hp, &sample[4..]).unwrap();
        c.seek(u64::from(u32::from_le_bytes(sample[..4].try_into().unwrap())) * 64);
        c.apply_keystream(&mut mask);
    } else {
        let mut block = aes::Block::default();
        block.copy_from_slice(sample);
        if suite == 0 {
            Aes128::new_from_slice(&hp)
                .unwrap()
                .encrypt_block(&mut block);
        } else {
            Aes256::new_from_slice(&hp)
                .unwrap()
                .encrypt_block(&mut block);
        }
        mask.copy_from_slice(&block[..5]);
    }
    bytes[0] ^= mask[0] & if long { 15 } else { 31 };
    for i in 0..4 {
        bytes[p + i] ^= mask[1 + i];
    }
}
pub fn varint(n: usize) -> Vec<u8> {
    if n < 64 {
        vec![n as u8]
    } else if n < 16384 {
        ((n as u16) | 0x4000).to_be_bytes().to_vec()
    } else {
        ((n as u32) | 0x80000000).to_be_bytes().to_vec()
    }
}
pub fn initial(hello: &[u8], dcid: &[u8], scid: &[u8], token: &[u8], v2: bool) -> Vec<u8> {
    let salt = hex::decode(if v2 {
        "0dede3def700a6db819381be6e269dcbf9bd2ed9"
    } else {
        "38762cf7f55934b34d179ae6a4c80cadccbb7f0a"
    })
    .unwrap();
    let (prk, _) = Hkdf::<Sha256>::extract(Some(&salt), dcid);
    let secret = expand(&prk, "client in", 32);
    let mut plain = vec![6, 0];
    plain.extend(varint(hello.len()));
    plain.extend(hello);
    plain.resize(1180.max(plain.len()), 0);
    let mut head = vec![if v2 { 0xd3 } else { 0xc3 }];
    head.extend(if v2 { 0x6b3343cfu32 } else { 1 }.to_be_bytes());
    head.push(dcid.len() as u8);
    head.extend(dcid);
    head.push(scid.len() as u8);
    head.extend(scid);
    head.extend(varint(token.len()));
    head.extend(token);
    head.extend(varint(4 + plain.len() + 16));
    let p = head.len();
    head.extend(0u32.to_be_bytes());
    let prefix = if v2 { "quicv2" } else { "quic" };
    let cipher = encrypt(&secret, 0, prefix, 0, &head, &plain);
    head.extend(cipher);
    protect(&secret, 0, prefix, p, &mut head, true);
    head
}
pub fn app(secret: &[u8], suite: u8, dcid: &[u8], pn: u32, frames: &[u8], v2: bool) -> Vec<u8> {
    let mut head = vec![0x43];
    head.extend(dcid);
    let p = head.len();
    head.extend(pn.to_be_bytes());
    let prefix = if v2 { "quicv2" } else { "quic" };
    let cipher = encrypt(secret, suite, prefix, u64::from(pn), &head, frames);
    head.extend(cipher);
    protect(secret, suite, prefix, p, &mut head, false);
    head
}
pub fn retry(odcid: &[u8], client: &[u8], server: &[u8], token: &[u8], v2: bool) -> Vec<u8> {
    let mut out = vec![if v2 { 0xcf } else { 0xff }];
    out.extend(if v2 { 0x6b3343cfu32 } else { 1 }.to_be_bytes());
    out.push(client.len() as u8);
    out.extend(client);
    out.push(server.len() as u8);
    out.extend(server);
    out.extend(token);
    let (key, iv) = if v2 {
        (
            "8fb4b01b56ac48e260fbcbcead7ccc92",
            "d86969bc2d7c6d9990efb04a",
        )
    } else {
        (
            "be0c690b9f66575a1d766b54e368c84e",
            "461599d35d632bf2239825bb",
        )
    };
    let key = hex::decode(key).unwrap();
    let iv = hex::decode(iv).unwrap();
    let mut aad = vec![odcid.len() as u8];
    aad.extend(odcid);
    aad.extend(&out);
    out.extend(
        Aes128Gcm::new_from_slice(&key)
            .unwrap()
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &[],
                    aad: &aad,
                },
            )
            .unwrap(),
    );
    out
}
pub fn stream(id: usize, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x0a];
    out.extend(varint(id));
    out.extend(varint(data.len()));
    out.extend(data);
    out
}
