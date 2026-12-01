//! In-memory SSLKEYLOGFILE decoding. No filesystem, logging or serialization of keys.
use crate::verify::{Result, MAX_INPUT};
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
use std::collections::BTreeMap;
use zeroize::Zeroize;
/// Parsed NSS key log. Contents are deliberately neither Debug nor serializable.
#[derive(Default)]
pub struct KeyLog {
    entries: BTreeMap<(String, Vec<u8>), Vec<u8>>,
}
impl Drop for KeyLog {
    fn drop(&mut self) {
        for secret in self.entries.values_mut() {
            secret.zeroize();
        }
    }
}
impl KeyLog {
    /// Parse bounded text, retaining only TLS 1.3 client handshake/application
    /// traffic secrets. Duplicate conflicting entries and malformed lines fail.
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_INPUT {
            return Err("key log exceeds limit".into());
        }
        let mut result = Self::default();
        for line in text
            .lines()
            .filter(|s| !s.trim().is_empty() && !s.trim_start().starts_with('#'))
        {
            let parts = line.split_whitespace().collect::<Vec<_>>();
            if parts.len() != 3 {
                return Err("invalid key log line".into());
            }
            if !matches!(
                parts[0],
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET" | "CLIENT_TRAFFIC_SECRET_0"
            ) {
                continue;
            }
            let random = hex::decode(parts[1]).map_err(|_| "invalid key log random")?;
            let secret = hex::decode(parts[2]).map_err(|_| "invalid key log secret")?;
            if random.len() != 32 || !matches!(secret.len(), 32 | 48) {
                return Err("invalid key log secret length".into());
            }
            if result
                .entries
                .insert((parts[0].into(), random), secret.clone())
                .is_some_and(|old| old != secret)
            {
                return Err("conflicting key log entries".into());
            }
        }
        if result.entries.is_empty() {
            return Err("no supported client traffic secrets".into());
        }
        Ok(result)
    }
    pub(crate) fn secret(&self, label: &str, random: &[u8]) -> Result<&[u8]> {
        self.entries
            .get(&(label.into(), random.to_vec()))
            .map(Vec::as_slice)
            .ok_or_else(|| "required traffic secret absent".into())
    }
}
/// TLS 1.3 packet protection algorithms supported by the key-log importer.
#[derive(Clone, Copy)]
pub(crate) enum Suite {
    Aes128,
    Aes256,
    ChaCha,
}
impl Suite {
    fn key_len(self) -> usize {
        if matches!(self, Self::Aes128) {
            16
        } else {
            32
        }
    }
}
pub(crate) fn expand(secret: &[u8], label: &str, n: usize) -> Result<Vec<u8>> {
    let label = format!("tls13 {label}");
    let mut info = (n as u16).to_be_bytes().to_vec();
    info.push(label.len() as u8);
    info.extend(label.as_bytes());
    info.push(0);
    let mut out = vec![0; n];
    if secret.len() == 48 {
        Hkdf::<Sha384>::from_prk(secret)
            .map_err(|_| "HKDF secret")?
            .expand(&info, &mut out)
            .map_err(|_| "HKDF expansion")?;
    } else {
        Hkdf::<Sha256>::from_prk(secret)
            .map_err(|_| "HKDF secret")?
            .expand(&info, &mut out)
            .map_err(|_| "HKDF expansion")?;
    }
    Ok(out)
}
pub(crate) struct Keys {
    key: Vec<u8>,
    iv: Vec<u8>,
    hp: Vec<u8>,
    suite: Suite,
}
impl Drop for Keys {
    fn drop(&mut self) {
        self.key.zeroize();
        self.iv.zeroize();
        self.hp.zeroize();
    }
}
impl Keys {
    pub fn new(secret: &[u8], suite: Suite, prefix: &str) -> Result<Self> {
        if matches!(suite, Suite::Aes256) != (secret.len() == 48) {
            return Err("traffic secret hash/suite mismatch".into());
        }
        let label = |suffix: &str| {
            if prefix.is_empty() {
                suffix.to_string()
            } else {
                format!("{prefix} {suffix}")
            }
        };
        Ok(Self {
            key: expand(secret, &label("key"), suite.key_len())?,
            iv: expand(secret, &label("iv"), 12)?,
            hp: if prefix.is_empty() {
                vec![]
            } else {
                expand(secret, &label("hp"), suite.key_len())?
            },
            suite,
        })
    }
    pub fn open(&self, pn: u64, aad: &[u8], bytes: &[u8]) -> Result<Vec<u8>> {
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&self.iv);
        for (a, b) in iv[4..].iter_mut().zip(pn.to_be_bytes()) {
            *a ^= b;
        }
        let payload = Payload { msg: bytes, aad };
        let out = match self.suite {
            Suite::Aes128 => Aes128Gcm::new_from_slice(&self.key)
                .map_err(|_| "AEAD key")?
                .decrypt(Nonce::from_slice(&iv), payload),
            Suite::Aes256 => Aes256Gcm::new_from_slice(&self.key)
                .map_err(|_| "AEAD key")?
                .decrypt(Nonce::from_slice(&iv), payload),
            Suite::ChaCha => ChaCha20Poly1305::new_from_slice(&self.key)
                .map_err(|_| "AEAD key")?
                .decrypt(Nonce::from_slice(&iv), payload),
        };
        out.map_err(|_| "traffic authentication failed".into())
    }
    pub fn mask(&self, sample: &[u8]) -> Result<[u8; 5]> {
        let sample: &[u8; 16] = sample.try_into().map_err(|_| "short QUIC HP sample")?;
        let mut mask = [0u8; 5];
        if matches!(self.suite, Suite::ChaCha) {
            let mut cipher =
                ChaCha20::new_from_slices(&self.hp, &sample[4..]).map_err(|_| "HP key")?;
            let counter = u32::from_le_bytes(sample[..4].try_into().map_err(|_| "HP counter")?);
            cipher.seek(u64::from(counter) * 64);
            cipher.apply_keystream(&mut mask);
        } else {
            let mut block = aes::Block::default();
            block.copy_from_slice(sample);
            if matches!(self.suite, Suite::Aes128) {
                Aes128::new_from_slice(&self.hp)
                    .map_err(|_| "HP key")?
                    .encrypt_block(&mut block);
            } else {
                Aes256::new_from_slice(&self.hp)
                    .map_err(|_| "HP key")?
                    .encrypt_block(&mut block);
            }
            mask.copy_from_slice(&block[..5]);
        }
        Ok(mask)
    }
}
pub(crate) fn suites(secret: &[u8]) -> Vec<Suite> {
    if secret.len() == 48 {
        vec![Suite::Aes256]
    } else {
        vec![Suite::Aes128, Suite::ChaCha]
    }
}
/// Authenticate/decrypt a directional TLS 1.3 byte stream using test traffic
/// secrets. Both handshake and application epochs have separate record counters.
/// TLS 1.2, early data and key updates are refused explicitly.
pub fn tls13(bytes: &[u8], log: &KeyLog) -> Result<Vec<u8>> {
    if bytes.len() > MAX_INPUT {
        return Err("TLS flow exceeds limit".into());
    }
    let hello = crate::verify::capture::tls_handshake(bytes)?;
    let random = hello.get(6..38).ok_or("short ClientHello random")?;
    let app = log.secret("CLIENT_TRAFFIC_SECRET_0", random)?;
    let handshake = log.secret("CLIENT_HANDSHAKE_TRAFFIC_SECRET", random).ok();
    let candidates = suites(app);
    for suite in candidates {
        if let Ok(plain) = tls_records(bytes, app, handshake, suite) {
            return Ok(plain);
        }
    }
    Err("TLS 1.3 authentication failed or unsupported epoch".into())
}
fn tls_records(
    bytes: &[u8],
    app: &[u8],
    handshake: Option<&[u8]>,
    suite: Suite,
) -> Result<Vec<u8>> {
    let app = Keys::new(app, suite, "")?;
    let handshake = handshake.map(|s| Keys::new(s, suite, "")).transpose()?;
    let (mut hs_seq, mut app_seq) = (0, 0);
    let mut application = false;
    let mut out = Vec::new();
    let mut p = 0;
    while p < bytes.len() {
        let head = bytes.get(p..p + 5).ok_or("truncated TLS record")?;
        let n = usize::from(u16::from_be_bytes([head[3], head[4]]));
        p += 5;
        let body = bytes.get(p..p + n).ok_or("truncated TLS record")?;
        p += n;
        match head[0] {
            22 if !application => {}
            20 if body == [1] && !application => {}
            23 => {
                if head[1..3] != [3, 3] || n > 16640 {
                    return Err("invalid TLS 1.3 record".into());
                }
                let plain = if !application {
                    if let Some(plain) = handshake
                        .as_ref()
                        .and_then(|k| k.open(hs_seq, head, body).ok())
                    {
                        hs_seq += 1;
                        plain
                    } else {
                        application = true;
                        let plain = app.open(app_seq, head, body)?;
                        app_seq += 1;
                        plain
                    }
                } else {
                    let plain = app.open(app_seq, head, body)?;
                    app_seq += 1;
                    plain
                };
                let end = plain
                    .iter()
                    .rposition(|b| *b != 0)
                    .ok_or("empty TLS inner plaintext")?;
                match plain[end] {
                    23 if application => out.extend(&plain[..end]),
                    22 if !application => {}
                    21 if plain[..end] == [1, 0] => {}
                    _ => return Err("unsupported TLS inner type/key update".into()),
                }
            }
            _ => return Err("unsupported TLS record/epoch".into()),
        }
    }
    if out.is_empty() {
        return Err("no authenticated TLS application data".into());
    }
    Ok(out)
}
