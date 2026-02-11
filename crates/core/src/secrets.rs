use serde::Deserialize;
use sqlx::{Postgres, Row, Transaction, postgres::PgRow};
use uuid::Uuid;

use crate::{crypto::EncryptedSecret, error::AppError};

pub const ALGO_NAME: &str = "chacha20poly1305";

#[derive(Debug, Deserialize)]
pub struct CreateSecretRequest {
    pub path: String,
    pub key: String,
    pub value: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateSecretRequest {
    pub value: String,
}

pub fn validate_create(payload: &CreateSecretRequest) -> Result<(), AppError> {
    if payload.path.trim().is_empty() || payload.key.trim().is_empty() {
        return Err(AppError::unprocessable("path and key are required"));
    }
    if payload.value.trim().is_empty() {
        return Err(AppError::unprocessable("value is required"));
    }
    Ok(())
}

pub fn validate_update(payload: &UpdateSecretRequest) -> Result<(), AppError> {
    if payload.value.trim().is_empty() {
        return Err(AppError::unprocessable("value is required"));
    }
    Ok(())
}

pub enum SecretRest {
    Secret {
        path: String,
        key: String,
    },
    Versions {
        path: String,
        key: String,
    },
    Version {
        path: String,
        key: String,
        version: i32,
    },
}

pub fn parse_secret_rest(rest: &str) -> Result<SecretRest, AppError> {
    let segments = rest
        .split('/')
        .filter(|entry| !entry.is_empty())
        .collect::<Vec<_>>();
    if segments.len() < 2 {
        return Err(AppError::bad_request("path must include key"));
    }

    if segments.len() >= 3 && segments.last() == Some(&"versions") {
        let key = segments[segments.len() - 2].to_string();
        let path = segments[..segments.len() - 2].join("/");
        return Ok(SecretRest::Versions { path, key });
    }

    if segments.len() >= 4 && segments[segments.len() - 2] == "versions" {
        let key = segments[segments.len() - 3].to_string();
        let path = segments[..segments.len() - 3].join("/");
        let version = segments[segments.len() - 1]
            .parse::<i32>()
            .map_err(|_| AppError::bad_request("invalid version"))?;
        return Ok(SecretRest::Version { path, key, version });
    }

    let (path, key) = split_path_key(&segments)?;
    Ok(SecretRest::Secret { path, key })
}

pub fn split_path_key(segments: &[&str]) -> Result<(String, String), AppError> {
    if segments.len() < 2 {
        return Err(AppError::bad_request("path must include key"));
    }
    let key = segments
        .last()
        .ok_or_else(|| AppError::bad_request("missing key"))?;
    let path = segments[..segments.len() - 1].join("/");
    Ok((path, key.to_string()))
}

pub fn default_envs() -> Vec<String> {
    let raw = std::env::var("ENVIRONMENTS").unwrap_or_else(|_| "dev,staging,prod".to_string());
    raw.split(',')
        .map(|entry| entry.trim().to_string())
        .filter(|entry| !entry.is_empty())
        .collect()
}

pub fn is_env_allowed(env: &str) -> bool {
    default_envs().iter().any(|entry| entry == env)
}

pub fn encrypted_from_row(row: &PgRow) -> Result<EncryptedSecret, AppError> {
    let ciphertext: Vec<u8> = row
        .try_get("ciphertext")
        .map_err(|_| AppError::internal("failed to read ciphertext"))?;
    let nonce: Vec<u8> = row
        .try_get("nonce")
        .map_err(|_| AppError::internal("failed to read nonce"))?;
    let enc_dek: Vec<u8> = row
        .try_get("enc_dek")
        .map_err(|_| AppError::internal("failed to read enc_dek"))?;
    let dek_nonce: Vec<u8> = row
        .try_get("dek_nonce")
        .map_err(|_| AppError::internal("failed to read dek nonce"))?;
    let kek_id: String = row
        .try_get("kek_id")
        .map_err(|_| AppError::internal("failed to read kek id"))?;

    Ok(EncryptedSecret {
        ciphertext,
        nonce: bytes_to_nonce(nonce)?,
        enc_dek,
        enc_dek_nonce: bytes_to_nonce(dek_nonce)?,
        kek_id,
    })
}

pub fn bytes_to_nonce(bytes: Vec<u8>) -> Result<[u8; 12], AppError> {
    if bytes.len() != 12 {
        return Err(AppError::internal("invalid nonce length"));
    }
    let mut out = [0u8; 12];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub async fn insert_version(
    tx: &mut Transaction<'_, Postgres>,
    secret_id: Uuid,
    version: i32,
    created_by: Uuid,
    encrypted: &EncryptedSecret,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO secret_versions \
         (secret_id, version, ciphertext, nonce, enc_dek, dek_nonce, algo, kek_id, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(secret_id)
    .bind(version)
    .bind(&encrypted.ciphertext)
    .bind(&encrypted.nonce[..])
    .bind(&encrypted.enc_dek)
    .bind(&encrypted.enc_dek_nonce[..])
    .bind(ALGO_NAME)
    .bind(&encrypted.kek_id)
    .bind(created_by)
    .execute(&mut **tx)
    .await
    .map_err(|_| AppError::internal("failed to insert secret version"))?;
    Ok(())
}
