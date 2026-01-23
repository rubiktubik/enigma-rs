use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::Serialize;
use sqlx::Row;
use uuid::Uuid;

use enigma_core::{
    access::{ensure_owner_or_maintainer, require_project_role},
    api_keys::{generate_api_token, validate_create_request, ApiKeyCreateRequest},
    auth::SessionUser,
    error::AppError,
    state::AppState,
};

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
    State(state): State<AppState>,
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
    State(state): State<AppState>,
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
    State(state): State<AppState>,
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use base64::Engine;
    use tower::ServiceExt;
    use axum::http::StatusCode;
    use enigma_core::{crypto::KekStore, rbac::SCOPE_SECRETS_READ, state::AppState};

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
        let keks = KekStore::from_parts(
            "k1".to_string(),
            base64::engine::general_purpose::STANDARD.encode(vec![7u8; 32]),
            vec![],
        )
        .unwrap();
        let app = crate::app::build_router(AppState { pool, keks });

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
