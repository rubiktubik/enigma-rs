use std::collections::HashSet;

use base64::Engine;
use rand::RngCore;
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    auth::hash_password,
    error::AppError,
    rbac::{SCOPE_ESO_READ, SCOPE_SECRETS_ADMIN, SCOPE_SECRETS_READ, SCOPE_SECRETS_WRITE},
};

#[derive(Debug, Deserialize)]
pub struct ApiKeyCreateRequest {
    pub name: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
}

pub fn validate_create_request(payload: &ApiKeyCreateRequest) -> Result<(), AppError> {
    if payload.name.trim().is_empty() {
        return Err(AppError::unprocessable("name is required"));
    }
    validate_scopes(&payload.scopes)
}

pub fn validate_scopes(scopes: &[String]) -> Result<(), AppError> {
    if scopes.is_empty() {
        return Err(AppError::unprocessable("scopes must not be empty"));
    }

    let allowed = [
        SCOPE_SECRETS_READ,
        SCOPE_SECRETS_WRITE,
        SCOPE_SECRETS_ADMIN,
        SCOPE_ESO_READ,
    ];
    let mut seen = HashSet::new();
    for scope in scopes {
        if !allowed.contains(&scope.as_str()) {
            return Err(AppError::unprocessable(format!("invalid scope: {scope}")));
        }
        if !seen.insert(scope) {
            return Err(AppError::unprocessable(format!("duplicate scope: {scope}")));
        }
    }
    Ok(())
}

pub fn generate_api_token() -> Result<(Uuid, String, String), AppError> {
    let id = Uuid::new_v4();
    let mut secret_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret_bytes);
    let token = format!("{id}.{secret}");
    let hash = hash_password(&secret)?;
    Ok((id, token, hash))
}
