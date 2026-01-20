use std::{collections::HashSet, str::FromStr};

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{
    auth::{hash_password, SessionUser},
    error::AppError,
    rbac::{Role, SCOPE_ESO_READ, SCOPE_SECRETS_ADMIN, SCOPE_SECRETS_READ, SCOPE_SECRETS_WRITE},
};

#[derive(Debug, Deserialize)]
pub struct ApiKeyCreateRequest {
    pub name: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ApiKeyCreateResponse {
    pub id: Uuid,
    pub name: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
    pub token: String,
}

#[derive(Debug, Serialize)]
pub struct ApiKeyListItem {
    pub id: Uuid,
    pub name: String,
    pub scopes: Vec<String>,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
}

pub async fn create_api_key(
    State(state): State<crate::app::AppState>,
    SessionUser { user_id }: SessionUser,
    Path(project): Path<String>,
    Json(payload): Json<ApiKeyCreateRequest>,
) -> Result<impl IntoResponse, AppError> {
    let (project_id, role) = require_project_role(&state.pool, &project, user_id).await?;
    ensure_owner_or_maintainer(role)?;
    validate_create_request(&payload)?;

    let (id, token, hash) = generate_api_token()?;

    sqlx::query(
        "INSERT INTO api_keys (id, project_id, created_by, name, token_hash, scopes, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz)",
    )
    .bind(id)
    .bind(project_id)
    .bind(user_id)
    .bind(&payload.name)
    .bind(hash.into_bytes())
    .bind(&payload.scopes)
    .bind(&payload.expires_at)
    .execute(&state.pool)
    .await
    .map_err(|_| AppError::internal("failed to create api key"))?;

    Ok((
        StatusCode::CREATED,
        Json(ApiKeyCreateResponse {
            id,
            name: payload.name,
            scopes: payload.scopes,
            expires_at: payload.expires_at,
            token,
        }),
    ))
}

pub async fn list_api_keys(
    State(state): State<crate::app::AppState>,
    SessionUser { user_id }: SessionUser,
    Path(project): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let (project_id, _role) = require_project_role(&state.pool, &project, user_id).await?;

    let rows = sqlx::query(
        "SELECT id, name, scopes, \
            to_char(created_at at time zone 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') as created_at, \
            CASE WHEN expires_at IS NULL THEN NULL ELSE to_char(expires_at at time zone 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') END as expires_at, \
            CASE WHEN last_used_at IS NULL THEN NULL ELSE to_char(last_used_at at time zone 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') END as last_used_at \
         FROM api_keys WHERE project_id = $1 ORDER BY created_at DESC",
    )
    .bind(project_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|_| AppError::internal("failed to list api keys"))?;

    let items = rows
        .into_iter()
        .map(|row| ApiKeyListItem {
            id: row.get("id"),
            name: row.get("name"),
            scopes: row.get("scopes"),
            created_at: row.get("created_at"),
            expires_at: row.get("expires_at"),
            last_used_at: row.get("last_used_at"),
        })
        .collect::<Vec<_>>();

    Ok(Json(items))
}

pub async fn delete_api_key(
    State(state): State<crate::app::AppState>,
    SessionUser { user_id }: SessionUser,
    Path((project, key_id)): Path<(String, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    let (project_id, role) = require_project_role(&state.pool, &project, user_id).await?;
    ensure_owner_or_maintainer(role)?;

    let result = sqlx::query("DELETE FROM api_keys WHERE id = $1 AND project_id = $2")
        .bind(key_id)
        .bind(project_id)
        .execute(&state.pool)
        .await
        .map_err(|_| AppError::internal("failed to delete api key"))?;

    if result.rows_affected() == 0 {
        return Err(AppError::not_found("api key not found"));
    }

    Ok(StatusCode::NO_CONTENT)
}

fn validate_create_request(payload: &ApiKeyCreateRequest) -> Result<(), AppError> {
    if payload.name.trim().is_empty() {
        return Err(AppError::unprocessable("name is required"));
    }
    if payload.scopes.is_empty() {
        return Err(AppError::unprocessable("scopes must not be empty"));
    }

    let allowed = [
        SCOPE_SECRETS_READ,
        SCOPE_SECRETS_WRITE,
        SCOPE_SECRETS_ADMIN,
        SCOPE_ESO_READ,
    ];
    let mut seen = HashSet::new();
    for scope in &payload.scopes {
        if !allowed.contains(&scope.as_str()) {
            return Err(AppError::unprocessable(format!("invalid scope: {scope}")));
        }
        if !seen.insert(scope) {
            return Err(AppError::unprocessable(format!("duplicate scope: {scope}")));
        }
    }
    Ok(())
}

fn ensure_owner_or_maintainer(role: Role) -> Result<(), AppError> {
    match role {
        Role::Owner | Role::Maintainer => Ok(()),
        _ => Err(AppError::forbidden("insufficient role")),
    }
}

async fn require_project_role(
    pool: &PgPool,
    project_slug: &str,
    user_id: Uuid,
) -> Result<(Uuid, Role), AppError> {
    let row = sqlx::query(
        "SELECT p.id as project_id, pm.role \
         FROM projects p \
         JOIN project_members pm ON pm.project_id = p.id \
         WHERE p.slug = $1 AND pm.user_id = $2",
    )
    .bind(project_slug)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| AppError::internal("failed to load project membership"))?;

    let row = row.ok_or_else(|| AppError::not_found("project not found"))?;
    let project_id: Uuid = row
        .try_get("project_id")
        .map_err(|_| AppError::internal("failed to read project id"))?;
    let role_str: String = row
        .try_get("role")
        .map_err(|_| AppError::internal("failed to read role"))?;
    let role = Role::from_str(&role_str).map_err(|_| AppError::internal("invalid role"))?;

    Ok((project_id, role))
}

fn generate_api_token() -> Result<(Uuid, String, String), AppError> {
    let id = Uuid::new_v4();
    let mut secret_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret_bytes);
    let token = format!("{id}.{secret}");
    let hash = hash_password(&secret)?;
    Ok((id, token, hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use base64::Engine;
    use tower::ServiceExt;
    use axum::http::StatusCode;

    #[test]
    fn generate_api_token_parses_with_uuid_prefix() {
        let (id, token, _hash) = generate_api_token().unwrap();
        let prefix = token
            .split_once('.')
            .map(|(left, _)| left)
            .unwrap();
        assert_eq!(prefix, id.to_string());
    }

    #[test]
    fn validate_scopes_rejects_invalid() {
        let payload = ApiKeyCreateRequest {
            name: "test".to_string(),
            scopes: vec!["invalid".to_string()],
            expires_at: None,
        };
        assert!(validate_create_request(&payload).is_err());
    }

    #[test]
    fn validate_scopes_rejects_duplicates() {
        let payload = ApiKeyCreateRequest {
            name: "test".to_string(),
            scopes: vec![
                SCOPE_SECRETS_READ.to_string(),
                SCOPE_SECRETS_READ.to_string(),
            ],
            expires_at: None,
        };
        assert!(validate_create_request(&payload).is_err());
    }

    #[tokio::test]
    async fn create_api_key_requires_session() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost/test")
            .expect("pool");
        let keks = crate::crypto::KekStore::from_parts(
            "k1".to_string(),
            base64::engine::general_purpose::STANDARD.encode(vec![7u8; 32]),
            vec![],
        )
        .unwrap();
        let app = crate::app::build_router(crate::app::AppState { pool, keks });

        let payload = serde_json::json!({
            "name": "key",
            "scopes": ["secrets:read"]
        });
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/projects/test/api-keys")
            .header("content-type", "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
