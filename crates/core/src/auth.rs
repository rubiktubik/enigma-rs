use axum::{
    extract::{FromRequestParts, State},
    http::{request::Parts, HeaderValue, StatusCode},
    response::IntoResponse,
    Json,
};
use axum_extra::extract::CookieJar;
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use thiserror::Error;
use uuid::Uuid;

use crate::{error::AppError, state::AppState};

pub const SESSION_COOKIE: &str = "sid";
const SESSION_TTL_DAYS: i64 = 7;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("account disabled")]
    AccountDisabled,
    #[error("missing authorization header")]
    MissingAuthHeader,
    #[error("invalid authorization header")]
    InvalidAuthHeader,
    #[error("invalid api token format")]
    InvalidTokenFormat,
    #[error("unknown api key")]
    UnknownApiKey,
    #[error("invalid api key")]
    InvalidApiKey,
    #[error("missing session")]
    MissingSession,
    #[error("invalid session")]
    InvalidSession,
    #[error("database error")]
    Database,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub user_id: Uuid,
}

#[derive(Debug, Clone)]
pub struct ApiKeyAuth {
    pub id: Uuid,
    pub project_id: Uuid,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SessionUser {
    pub user_id: Uuid,
}

pub async fn login(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(payload): Json<LoginRequest>,
) -> Result<impl IntoResponse, AppError> {
    let user_id = authenticate_user(&state.pool, &payload.email, &payload.password).await?;
    let cookie = issue_session_cookie(&state.pool, user_id).await?;
    let jar = jar.add(cookie);
    Ok((jar, Json(LoginResponse { user_id })))
}

pub async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<impl IntoResponse, AppError> {
    let Some(cookie) = jar.get(SESSION_COOKIE) else {
        return Ok((jar, StatusCode::NO_CONTENT));
    };

    if let Ok(session_id) = Uuid::parse_str(cookie.value()) {
        let _ = sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1")
            .bind(session_id)
            .execute(&state.pool)
            .await;
    }

    let jar = jar.remove(cookie::Cookie::from(SESSION_COOKIE));
    Ok((jar, StatusCode::NO_CONTENT))
}

impl ApiKeyAuth {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|entry| entry == scope)
    }
}

impl FromRequestParts<AppState> for ApiKeyAuth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .ok_or_else(|| AppError::unauthorized("missing authorization"))?;
        let token = parse_bearer_token(header)
            .ok_or_else(|| AppError::unauthorized("invalid authorization"))?;

        let (id, secret) = parse_api_token(token)
            .map_err(|_| AppError::unauthorized("invalid token"))?;

        let row = sqlx::query("SELECT token_hash, scopes, project_id FROM api_keys WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|_| AppError::internal("failed to query api key"))?;
        let row = row.ok_or_else(|| AppError::unauthorized("unknown api key"))?;

        let token_hash: Vec<u8> = row
            .try_get("token_hash")
            .map_err(|_| AppError::internal("failed to read api key hash"))?;
        let scopes: Vec<String> = row
            .try_get("scopes")
            .map_err(|_| AppError::internal("failed to read api key scopes"))?;
        let project_id: Uuid = row
            .try_get("project_id")
            .map_err(|_| AppError::internal("failed to read api key project"))?;

        if !verify_password(&secret, &hash_bytes_to_string(token_hash)?) {
            return Err(AppError::unauthorized("invalid api key"));
        }

        Ok(ApiKeyAuth {
            id,
            project_id,
            scopes,
        })
    }
}

impl FromRequestParts<AppState> for SessionUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let cookie = jar
            .get(SESSION_COOKIE)
            .ok_or_else(|| AppError::unauthorized("missing session"))?;

        let session_id = Uuid::parse_str(cookie.value())
            .map_err(|_| AppError::unauthorized("invalid session"))?;
        let row = sqlx::query(
            "SELECT user_id FROM sessions \
             WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()",
        )
        .bind(session_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| AppError::internal("failed to query session"))?;

        let row = row.ok_or_else(|| AppError::unauthorized("invalid session"))?;
        let user_id: Uuid = row
            .try_get("user_id")
            .map_err(|_| AppError::internal("failed to read session user"))?;

        Ok(SessionUser { user_id })
    }
}

pub fn hash_password(password: &str) -> Result<String, AppError> {
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|_| AppError::internal("failed to hash password"))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let parsed = PasswordHash::new(hash);
    let Ok(parsed) = parsed else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

async fn create_session(pool: &PgPool, user_id: Uuid) -> Result<Uuid, AppError> {
    let session_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sessions (id, user_id, expires_at) \
         VALUES ($1, $2, now() + ($3 || ' days')::interval)",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(SESSION_TTL_DAYS)
    .execute(pool)
    .await
    .map_err(|_| AppError::internal("failed to create session"))?;
    Ok(session_id)
}

pub async fn authenticate_user(
    pool: &PgPool,
    email: &str,
    password: &str,
) -> Result<Uuid, AppError> {
    let row = sqlx::query(
        "SELECT id, password_hash, disabled_at IS NOT NULL AS disabled \
         FROM users WHERE email = $1",
    )
    .bind(email)
    .fetch_optional(pool)
    .await
    .map_err(|_| AppError::internal("failed to query user"))?;

    let row = row.ok_or_else(|| AppError::unauthorized("invalid credentials"))?;

    let disabled: bool = row
        .try_get("disabled")
        .map_err(|_| AppError::internal("failed to read user state"))?;
    if disabled {
        return Err(AppError::forbidden("account disabled"));
    }

    let user_id: Uuid = row
        .try_get("id")
        .map_err(|_| AppError::internal("failed to read user id"))?;
    let password_hash: String = row
        .try_get("password_hash")
        .map_err(|_| AppError::internal("failed to read password hash"))?;

    if !verify_password(password, &password_hash) {
        return Err(AppError::unauthorized("invalid credentials"));
    }

    Ok(user_id)
}

pub async fn issue_session_cookie(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<cookie::Cookie<'static>, AppError> {
    let session_id = create_session(pool, user_id).await?;
    let mut cookie = cookie::Cookie::new(SESSION_COOKIE, session_id.to_string());
    cookie.set_http_only(true);
    cookie.set_same_site(cookie::SameSite::Lax);
    cookie.set_path("/");
    Ok(cookie)
}

fn parse_bearer_token(header: &HeaderValue) -> Option<&str> {
    let value = header.to_str().ok()?;
    let token = value.strip_prefix("Bearer ")?;
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

fn parse_api_token(token: &str) -> Result<(Uuid, String), AuthError> {
    let (id, secret) = token
        .split_once('.')
        .ok_or(AuthError::InvalidTokenFormat)?;
    let id = Uuid::parse_str(id).map_err(|_| AuthError::InvalidTokenFormat)?;
    if secret.is_empty() {
        return Err(AuthError::InvalidTokenFormat);
    }
    Ok((id, secret.to_string()))
}

fn hash_bytes_to_string(bytes: Vec<u8>) -> Result<String, AppError> {
    let text = String::from_utf8(bytes).map_err(|_| AppError::internal("invalid hash bytes"))?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_api_token_requires_uuid_and_secret() {
        let err = parse_api_token("not-a-uuid").unwrap_err();
        assert!(matches!(err, AuthError::InvalidTokenFormat));

        let token = format!("{}.", Uuid::new_v4());
        let err = parse_api_token(&token).unwrap_err();
        assert!(matches!(err, AuthError::InvalidTokenFormat));
    }

    #[test]
    fn parse_bearer_token_requires_prefix_and_value() {
        let header = HeaderValue::from_static("Basic abc");
        assert!(parse_bearer_token(&header).is_none());

        let header = HeaderValue::from_static("Bearer ");
        assert!(parse_bearer_token(&header).is_none());

        let header = HeaderValue::from_static("Bearer abc.def");
        assert_eq!(parse_bearer_token(&header), Some("abc.def"));
    }

    #[test]
    fn hash_and_verify_password() {
        let hash = hash_password("secret").unwrap();
        assert!(verify_password("secret", &hash));
        assert!(!verify_password("wrong", &hash));
    }

    #[test]
    fn api_key_auth_scope_check() {
        let auth = ApiKeyAuth {
            id: Uuid::new_v4(),
            project_id: Uuid::new_v4(),
            scopes: vec!["secrets:read".to_string(), "eso:read".to_string()],
        };
        assert!(auth.has_scope("secrets:read"));
        assert!(!auth.has_scope("secrets:write"));
    }
}
