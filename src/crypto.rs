use std::{collections::HashMap, env};

use base64::Engine;
use chacha20poly1305::{
    aead::{Aead, AeadCore, Payload},
    ChaCha20Poly1305, Key, KeyInit,
};
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use thiserror::Error;

const KEK_CURRENT_ID_ENV: &str = "KEK_CURRENT_ID";
const KEK_CURRENT_B64_ENV: &str = "KEK_CURRENT_B64";
const KEK_OLD_KEYS_B64_ENV: &str = "KEK_OLD_KEYS_B64";
const KEK_OLD_PREFIX: &str = "KEK_OLD_";
const KEK_OLD_SUFFIX: &str = "_B64";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("missing env var {0}")]
    MissingEnv(&'static str),
    #[error("invalid base64 in {0}")]
    InvalidBase64(String),
    #[error("invalid key length in {0}")]
    InvalidKeyLength(String),
    #[error("unknown kek id {0}")]
    UnknownKekId(String),
    #[error("failed to encrypt payload")]
    Encrypt,
    #[error("failed to decrypt payload")]
    Decrypt,
    #[error("invalid KEK_OLD_KEYS_B64 json")]
    InvalidOldKeysJson,
}

#[derive(Debug, Clone)]
pub struct KekStore {
    current_id: String,
    keys: HashMap<String, [u8; 32]>,
}

impl KekStore {
    pub fn from_env() -> Result<Self, CryptoError> {
        let current_id = env::var(KEK_CURRENT_ID_ENV)
            .map_err(|_| CryptoError::MissingEnv(KEK_CURRENT_ID_ENV))?;
        let current_b64 = env::var(KEK_CURRENT_B64_ENV)
            .map_err(|_| CryptoError::MissingEnv(KEK_CURRENT_B64_ENV))?;

        let old_json = env::var(KEK_OLD_KEYS_B64_ENV).ok();
        let mut old_keys = parse_old_keys(old_json)?;

        for (name, value) in env::vars() {
            if name.starts_with(KEK_OLD_PREFIX) && name.ends_with(KEK_OLD_SUFFIX) {
                let id = name.trim_start_matches(KEK_OLD_PREFIX);
                let id = id.trim_end_matches(KEK_OLD_SUFFIX);
                if !id.is_empty() {
                    old_keys.push((id.to_string(), value));
                }
            }
        }

        Self::from_parts(current_id, current_b64, old_keys)
    }

    pub fn from_parts(
        current_id: String,
        current_b64: String,
        old_keys: Vec<(String, String)>,
    ) -> Result<Self, CryptoError> {
        let mut keys = HashMap::new();
        let current_key = decode_key(&current_b64, KEK_CURRENT_B64_ENV)?;
        keys.insert(current_id.clone(), current_key);

        for (id, b64) in old_keys {
            let key = decode_key(&b64, &format!("{KEK_OLD_PREFIX}{id}{KEK_OLD_SUFFIX}"))?;
            keys.insert(id, key);
        }

        Ok(Self { current_id, keys })
    }

    pub fn current_id(&self) -> &str {
        &self.current_id
    }

    pub fn key_for(&self, kek_id: &str) -> Option<&[u8; 32]> {
        self.keys.get(kek_id)
    }
}

#[derive(Debug, Clone)]
pub struct SecretAad<'a> {
    pub project_slug: &'a str,
    pub env: &'a str,
    pub path: &'a str,
    pub key: &'a str,
    pub version: u64,
    pub secret_id: &'a str,
}

impl SecretAad<'_> {
    pub fn to_bytes(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.project_slug, self.env, self.path, self.key, self.version, self.secret_id
        )
        .into_bytes()
    }
}

#[derive(Debug, Clone)]
pub struct EncryptedSecret {
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 12],
    pub enc_dek: Vec<u8>,
    pub enc_dek_nonce: [u8; 12],
    pub kek_id: String,
}

pub fn encrypt(
    plaintext: &[u8],
    aad: &SecretAad<'_>,
    keks: &KekStore,
) -> Result<EncryptedSecret, CryptoError> {
    encrypt_with_kek(plaintext, aad, keks, keks.current_id())
}

pub fn decrypt(
    payload: &EncryptedSecret,
    aad: &SecretAad<'_>,
    keks: &KekStore,
) -> Result<Vec<u8>, CryptoError> {
    let kek = keks
        .key_for(&payload.kek_id)
        .ok_or_else(|| CryptoError::UnknownKekId(payload.kek_id.clone()))?;
    let dek = unwrap_dek(payload, kek, aad.secret_id)?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&dek));
    let nonce = chacha20poly1305::Nonce::from_slice(&payload.nonce);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &payload.ciphertext,
                aad: &aad.to_bytes(),
            },
        )
        .map_err(|_| CryptoError::Decrypt)
}

pub fn encrypt_with_kek(
    plaintext: &[u8],
    aad: &SecretAad<'_>,
    keks: &KekStore,
    kek_id: &str,
) -> Result<EncryptedSecret, CryptoError> {
    let kek = keks
        .key_for(kek_id)
        .ok_or_else(|| CryptoError::UnknownKekId(kek_id.to_string()))?;

    let mut dek = [0u8; 32];
    OsRng.fill_bytes(&mut dek);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&dek));
    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad.to_bytes(),
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;

    let (enc_dek, enc_dek_nonce) = wrap_dek(&dek, kek, aad.secret_id, kek_id)?;
    Ok(EncryptedSecret {
        ciphertext,
        nonce: nonce_to_bytes(&nonce),
        enc_dek,
        enc_dek_nonce,
        kek_id: kek_id.to_string(),
    })
}

fn wrap_dek(
    dek: &[u8; 32],
    kek: &[u8; 32],
    secret_id: &str,
    kek_id: &str,
) -> Result<(Vec<u8>, [u8; 12]), CryptoError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(kek));
    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
    let aad = wrap_aad(secret_id, kek_id);
    let enc_dek = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: dek,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;
    Ok((enc_dek, nonce_to_bytes(&nonce)))
}

fn unwrap_dek(
    payload: &EncryptedSecret,
    kek: &[u8; 32],
    secret_id: &str,
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(kek));
    let nonce = chacha20poly1305::Nonce::from_slice(&payload.enc_dek_nonce);
    let aad = wrap_aad(secret_id, payload.kek_id.as_str());
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &payload.enc_dek,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)
}

fn wrap_aad(secret_id: &str, kek_id: &str) -> Vec<u8> {
    format!("{secret_id}|{kek_id}").into_bytes()
}

fn decode_key(b64: &str, label: &str) -> Result<[u8; 32], CryptoError> {
    let engine = base64::engine::general_purpose::STANDARD;
    let bytes = engine
        .decode(b64)
        .map_err(|_| CryptoError::InvalidBase64(label.to_string()))?;
    if bytes.len() != 32 {
        return Err(CryptoError::InvalidKeyLength(label.to_string()));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn nonce_to_bytes(nonce: &chacha20poly1305::Nonce) -> [u8; 12] {
    let mut out = [0u8; 12];
    out.copy_from_slice(nonce.as_slice());
    out
}

#[derive(Debug, Deserialize)]
struct OldKeyEntry {
    id: String,
    b64: String,
}

fn parse_old_keys(old_json: Option<String>) -> Result<Vec<(String, String)>, CryptoError> {
    let Some(payload) = old_json else {
        return Ok(Vec::new());
    };
    let entries: Vec<OldKeyEntry> =
        serde_json::from_str(&payload).map_err(|_| CryptoError::InvalidOldKeysJson)?;
    Ok(entries
        .into_iter()
        .map(|entry| (entry.id, entry.b64))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64_key(byte: u8) -> String {
        let key = vec![byte; 32];
        base64::engine::general_purpose::STANDARD.encode(key)
    }

    #[test]
    fn crypto_roundtrip() {
        let keks = KekStore::from_parts("k1".to_string(), b64_key(7), vec![]).unwrap();
        let aad = SecretAad {
            project_slug: "proj",
            env: "dev",
            path: "apps/api",
            key: "secret",
            version: 1,
            secret_id: "sec-1",
        };
        let payload = encrypt(b"top-secret", &aad, &keks).unwrap();
        let plaintext = decrypt(&payload, &aad, &keks).unwrap();
        assert_eq!(plaintext, b"top-secret");
    }

    #[test]
    fn crypto_aad_binding_fails_on_mismatch() {
        let keks = KekStore::from_parts("k1".to_string(), b64_key(7), vec![]).unwrap();
        let aad = SecretAad {
            project_slug: "proj",
            env: "dev",
            path: "apps/api",
            key: "secret",
            version: 1,
            secret_id: "sec-1",
        };
        let payload = encrypt(b"top-secret", &aad, &keks).unwrap();
        let bad_aad = SecretAad {
            version: 2,
            ..aad
        };
        let err = decrypt(&payload, &bad_aad, &keks).unwrap_err();
        assert!(matches!(err, CryptoError::Decrypt));
    }

    #[test]
    fn crypto_key_rotation_support() {
        let keks_old = KekStore::from_parts("k1".to_string(), b64_key(1), vec![]).unwrap();
        let aad = SecretAad {
            project_slug: "proj",
            env: "prod",
            path: "apps/api",
            key: "secret",
            version: 1,
            secret_id: "sec-1",
        };
        let payload = encrypt(b"top-secret", &aad, &keks_old).unwrap();

        let keks_new = KekStore::from_parts(
            "k2".to_string(),
            b64_key(2),
            vec![("k1".to_string(), b64_key(1))],
        )
        .unwrap();
        let plaintext = decrypt(&payload, &aad, &keks_new).unwrap();
        assert_eq!(plaintext, b"top-secret");
    }
}
