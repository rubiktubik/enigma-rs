use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use enigma_core::{
    access::{ensure_write_role, require_project_role},
    auth::SessionUser,
    crypto::{self, SecretAad},
    error::AppError,
    secrets::{self as core_secrets, CreateSecretRequest, SecretRest, UpdateSecretRequest},
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub path: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SecretListItem {
    pub path: String,
    pub key: String,
    pub latest_version: i32,
    pub updated_at: String,
}

#[derive(Debug, Serialize)]
pub struct SecretValueResponse {
    pub value: String,
    pub version: i32,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct SecretVersionItem {
    pub version: i32,
    pub created_at: String,
    pub created_by: Option<Uuid>,
}

pub async fn list_secrets(
    State(state): State<AppState>,
    SessionUser { user_id }: SessionUser,
    Path((project, env)): Path<(String, String)>,
    Query(query): Query<ListQuery>,
) -> Result<Response, AppError> {
    let (project_id, _role) = require_project_role(&state.pool, &project, user_id).await?;
    let rows = if let Some(path) = query.path {
        sqlx::query(
            "SELECT path, key, latest_version, \
             to_char(updated_at at time zone 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') as updated_at \
             FROM secrets WHERE project_id = $1 AND env = $2 AND path = $3 AND deleted_at IS NULL",
        )
        .bind(project_id)
        .bind(&env)
        .bind(path)
        .fetch_all(&state.pool)
        .await
        .map_err(|_| AppError::internal("failed to list secrets"))?
    } else {
        sqlx::query(
            "SELECT path, key, latest_version, \
             to_char(updated_at at time zone 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') as updated_at \
             FROM secrets WHERE project_id = $1 AND env = $2 AND deleted_at IS NULL",
        )
        .bind(project_id)
        .bind(&env)
        .fetch_all(&state.pool)
        .await
        .map_err(|_| AppError::internal("failed to list secrets"))?
    };

    let items = rows
        .into_iter()
        .map(|row| SecretListItem {
            path: row.get("path"),
            key: row.get("key"),
            latest_version: row.get("latest_version"),
            updated_at: row.get("updated_at"),
        })
        .collect::<Vec<_>>();

    Ok(Json(items).into_response())
}

pub async fn create_secret(
    State(state): State<AppState>,
    SessionUser { user_id }: SessionUser,
    Path((project, env)): Path<(String, String)>,
    Json(payload): Json<CreateSecretRequest>,
) -> Result<Response, AppError> {
    core_secrets::validate_create(&payload)?;
    let (project_id, role) = require_project_role(&state.pool, &project, user_id).await?;
    ensure_write_role(role)?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|_| AppError::internal("failed to start transaction"))?;

    let existing = sqlx::query(
        "SELECT id FROM secrets \
         WHERE project_id = $1 AND env = $2 AND path = $3 AND key = $4 AND deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(&env)
    .bind(&payload.path)
    .bind(&payload.key)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| AppError::internal("failed to check secret"))?;

    if existing.is_some() {
        return Err(AppError::conflict("secret already exists"));
    }

    let secret_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO secrets (id, project_id, env, path, key, latest_version, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, 1, now(), now())",
    )
    .bind(secret_id)
    .bind(project_id)
    .bind(&env)
    .bind(&payload.path)
    .bind(&payload.key)
    .execute(&mut *tx)
    .await
    .map_err(|_| AppError::internal("failed to create secret"))?;

    let secret_id_str = secret_id.to_string();
    let aad = SecretAad {
        project_slug: &project,
        env: &env,
        path: &payload.path,
        key: &payload.key,
        version: 1,
        secret_id: &secret_id_str,
    };
    let encrypted = crypto::encrypt(payload.value.as_bytes(), &aad, &state.keks)
        .map_err(|_| AppError::internal("failed to encrypt secret"))?;

    core_secrets::insert_version(&mut tx, secret_id, 1, user_id, &encrypted).await?;
    tx.commit()
        .await
        .map_err(|_| AppError::internal("failed to commit secret"))?;

    Ok(StatusCode::CREATED.into_response())
}

pub async fn get_secret(
    State(state): State<AppState>,
    SessionUser { user_id }: SessionUser,
    Path((project, env, rest)): Path<(String, String, String)>,
) -> Result<Response, AppError> {
    match core_secrets::parse_secret_rest(&rest)? {
        SecretRest::Secret { path, key } => {
            get_secret_value(&state, user_id, &project, &env, &path, &key).await
        }
        SecretRest::Versions { path, key } => {
            list_secret_versions(&state, user_id, &project, &env, &path, &key).await
        }
        SecretRest::Version { path, key, version } => {
            get_secret_version_value(&state, user_id, &project, &env, &path, &key, version).await
        }
    }
}

pub async fn update_secret(
    State(state): State<AppState>,
    SessionUser { user_id }: SessionUser,
    Path((project, env, rest)): Path<(String, String, String)>,
    Json(payload): Json<UpdateSecretRequest>,
) -> Result<Response, AppError> {
    let SecretRest::Secret { path, key } = core_secrets::parse_secret_rest(&rest)? else {
        return Err(AppError::bad_request("invalid secret path"));
    };
    update_secret_value(&state, user_id, &project, &env, &path, &key, payload).await
}

pub async fn delete_secret(
    State(state): State<AppState>,
    SessionUser { user_id }: SessionUser,
    Path((project, env, rest)): Path<(String, String, String)>,
) -> Result<Response, AppError> {
    let SecretRest::Secret { path, key } = core_secrets::parse_secret_rest(&rest)? else {
        return Err(AppError::bad_request("invalid secret path"));
    };
    delete_secret_value(&state, user_id, &project, &env, &path, &key).await
}

async fn get_secret_value(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
) -> Result<Response, AppError> {
    let (project_id, _role) = require_project_role(&state.pool, project, user_id).await?;
    let row = sqlx::query(
        "SELECT s.id as secret_id, s.latest_version, sv.ciphertext, sv.nonce, sv.enc_dek, \
             sv.dek_nonce, sv.kek_id, \
             to_char(sv.created_at at time zone 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') as created_at \
         FROM secrets s \
         JOIN secret_versions sv ON sv.secret_id = s.id AND sv.version = s.latest_version \
         WHERE s.project_id = $1 AND s.env = $2 AND s.path = $3 AND s.key = $4 AND s.deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(env)
    .bind(path)
    .bind(key)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| AppError::internal("failed to load secret"))?;

    let row = row.ok_or_else(|| AppError::not_found("secret not found"))?;
    let secret_id: Uuid = row
        .try_get("secret_id")
        .map_err(|_| AppError::internal("failed to read secret id"))?;
    let latest_version: i32 = row
        .try_get("latest_version")
        .map_err(|_| AppError::internal("failed to read version"))?;

    let payload = core_secrets::encrypted_from_row(&row)?;
    let secret_id_str = secret_id.to_string();
    let aad = SecretAad {
        project_slug: project,
        env,
        path,
        key,
        version: latest_version as u64,
        secret_id: &secret_id_str,
    };
    let plaintext = crypto::decrypt(&payload, &aad, &state.keks)
        .map_err(|_| AppError::internal("failed to decrypt secret"))?;

    let created_at: String = row
        .try_get("created_at")
        .map_err(|_| AppError::internal("failed to read timestamp"))?;

    let value =
        String::from_utf8(plaintext).map_err(|_| AppError::internal("invalid secret encoding"))?;

    Ok(Json(SecretValueResponse {
        value,
        version: latest_version,
        created_at,
    })
    .into_response())
}

async fn list_secret_versions(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
) -> Result<Response, AppError> {
    let (project_id, _role) = require_project_role(&state.pool, project, user_id).await?;
    let row = sqlx::query(
        "SELECT id FROM secrets \
         WHERE project_id = $1 AND env = $2 AND path = $3 AND key = $4 AND deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(env)
    .bind(path)
    .bind(key)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| AppError::internal("failed to load secret"))?;

    let row = row.ok_or_else(|| AppError::not_found("secret not found"))?;
    let secret_id: Uuid = row
        .try_get("id")
        .map_err(|_| AppError::internal("failed to read secret id"))?;

    let rows = sqlx::query(
        "SELECT version, created_by, \
            to_char(created_at at time zone 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') as created_at \
         FROM secret_versions WHERE secret_id = $1 ORDER BY version DESC",
    )
    .bind(secret_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|_| AppError::internal("failed to list versions"))?;

    let items = rows
        .into_iter()
        .map(|row| SecretVersionItem {
            version: row.get("version"),
            created_by: row.get("created_by"),
            created_at: row.get("created_at"),
        })
        .collect::<Vec<_>>();

    Ok(Json(items).into_response())
}

async fn get_secret_version_value(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
    version: i32,
) -> Result<Response, AppError> {
    let (project_id, _role) = require_project_role(&state.pool, project, user_id).await?;
    let row = sqlx::query(
        "SELECT s.id as secret_id, sv.ciphertext, sv.nonce, sv.enc_dek, sv.dek_nonce, sv.kek_id, \
            to_char(sv.created_at at time zone 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') as created_at \
         FROM secrets s \
         JOIN secret_versions sv ON sv.secret_id = s.id AND sv.version = $5 \
         WHERE s.project_id = $1 AND s.env = $2 AND s.path = $3 AND s.key = $4 AND s.deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(env)
    .bind(path)
    .bind(key)
    .bind(version)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| AppError::internal("failed to load secret version"))?;

    let row = row.ok_or_else(|| AppError::not_found("secret not found"))?;
    let secret_id: Uuid = row
        .try_get("secret_id")
        .map_err(|_| AppError::internal("failed to read secret id"))?;
    let payload = core_secrets::encrypted_from_row(&row)?;
    let secret_id_str = secret_id.to_string();
    let aad = SecretAad {
        project_slug: project,
        env,
        path,
        key,
        version: version as u64,
        secret_id: &secret_id_str,
    };
    let plaintext = crypto::decrypt(&payload, &aad, &state.keks)
        .map_err(|_| AppError::internal("failed to decrypt secret"))?;
    let value =
        String::from_utf8(plaintext).map_err(|_| AppError::internal("invalid secret encoding"))?;

    let created_at: String = row
        .try_get("created_at")
        .map_err(|_| AppError::internal("failed to read timestamp"))?;

    Ok(Json(SecretValueResponse {
        value,
        version,
        created_at,
    })
    .into_response())
}

async fn update_secret_value(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
    payload: UpdateSecretRequest,
) -> Result<Response, AppError> {
    core_secrets::validate_update(&payload)?;
    let (project_id, role) = require_project_role(&state.pool, project, user_id).await?;
    ensure_write_role(role)?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|_| AppError::internal("failed to start transaction"))?;

    let row = sqlx::query(
        "SELECT id, latest_version FROM secrets \
         WHERE project_id = $1 AND env = $2 AND path = $3 AND key = $4 AND deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(env)
    .bind(path)
    .bind(key)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| AppError::internal("failed to load secret"))?;

    let row = row.ok_or_else(|| AppError::not_found("secret not found"))?;
    let secret_id: Uuid = row
        .try_get("id")
        .map_err(|_| AppError::internal("failed to read secret id"))?;
    let latest_version: i32 = row
        .try_get("latest_version")
        .map_err(|_| AppError::internal("failed to read version"))?;
    let next_version = latest_version + 1;

    let secret_id_str = secret_id.to_string();
    let aad = SecretAad {
        project_slug: project,
        env,
        path,
        key,
        version: next_version as u64,
        secret_id: &secret_id_str,
    };
    let encrypted = crypto::encrypt(payload.value.as_bytes(), &aad, &state.keks)
        .map_err(|_| AppError::internal("failed to encrypt secret"))?;
    core_secrets::insert_version(&mut tx, secret_id, next_version, user_id, &encrypted).await?;

    sqlx::query("UPDATE secrets SET latest_version = $1, updated_at = now() WHERE id = $2")
        .bind(next_version)
        .bind(secret_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| AppError::internal("failed to update secret"))?;

    tx.commit()
        .await
        .map_err(|_| AppError::internal("failed to commit secret"))?;

    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn delete_secret_value(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
) -> Result<Response, AppError> {
    let (project_id, role) = require_project_role(&state.pool, project, user_id).await?;
    ensure_write_role(role)?;

    let result = sqlx::query(
        "UPDATE secrets SET deleted_at = now(), updated_at = now() \
         WHERE project_id = $1 AND env = $2 AND path = $3 AND key = $4 AND deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(env)
    .bind(path)
    .bind(key)
    .execute(&state.pool)
    .await
    .map_err(|_| AppError::internal("failed to delete secret"))?;

    if result.rows_affected() == 0 {
        return Err(AppError::not_found("secret not found"));
    }

    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_create_requires_fields() {
        let err = core_secrets::validate_create(&CreateSecretRequest {
            path: "".to_string(),
            key: "".to_string(),
            value: "".to_string(),
        })
        .unwrap_err();
        assert_eq!(
            err.into_response().status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[test]
    fn validate_update_requires_value() {
        let err = core_secrets::validate_update(&UpdateSecretRequest {
            value: "".to_string(),
        })
        .unwrap_err();
        assert_eq!(
            err.into_response().status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[test]
    fn parse_secret_rest_versions() {
        let rest = "apps/payment/DATABASE_URL/versions";
        let parsed = core_secrets::parse_secret_rest(rest).unwrap();
        match parsed {
            SecretRest::Versions { path, key } => {
                assert_eq!(path, "apps/payment");
                assert_eq!(key, "DATABASE_URL");
            }
            _ => panic!("unexpected parse"),
        }
    }
}
