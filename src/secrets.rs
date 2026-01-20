use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::str::FromStr;
use uuid::Uuid;

use crate::{
    app::AppState,
    auth::SessionUser,
    crypto::{self, EncryptedSecret, SecretAad},
    error::AppError,
    rbac::Role,
};

const ALGO_NAME: &str = "chacha20poly1305";

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub path: Option<String>,
}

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
    validate_create(&payload)?;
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

    insert_version(&mut tx, secret_id, 1, user_id, &encrypted).await?;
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
    match parse_secret_rest(&rest)? {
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
    let SecretRest::Secret { path, key } = parse_secret_rest(&rest)? else {
        return Err(AppError::bad_request("invalid secret path"));
    };
    update_secret_value(&state, user_id, &project, &env, &path, &key, payload).await
}

pub async fn delete_secret(
    State(state): State<AppState>,
    SessionUser { user_id }: SessionUser,
    Path((project, env, rest)): Path<(String, String, String)>,
) -> Result<Response, AppError> {
    let SecretRest::Secret { path, key } = parse_secret_rest(&rest)? else {
        return Err(AppError::bad_request("invalid secret path"));
    };
    delete_secret_value(&state, user_id, &project, &env, &path, &key).await
}

fn validate_create(payload: &CreateSecretRequest) -> Result<(), AppError> {
    if payload.path.trim().is_empty() || payload.key.trim().is_empty() {
        return Err(AppError::unprocessable("path and key are required"));
    }
    if payload.value.is_empty() {
        return Err(AppError::unprocessable("value is required"));
    }
    Ok(())
}

fn validate_update(payload: &UpdateSecretRequest) -> Result<(), AppError> {
    if payload.value.is_empty() {
        return Err(AppError::unprocessable("value is required"));
    }
    Ok(())
}

fn ensure_write_role(role: Role) -> Result<(), AppError> {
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

enum SecretRest {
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

fn parse_secret_rest(rest: &str) -> Result<SecretRest, AppError> {
    let mut segments = rest
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    if segments.len() < 2 {
        return Err(AppError::bad_request("path must include key"));
    }

    if segments.last() == Some(&"versions") {
        segments.pop();
        let (path, key) = split_path_key(&segments)?;
        return Ok(SecretRest::Versions { path, key });
    }

    if segments.len() >= 3 && segments.get(segments.len() - 2) == Some(&"versions") {
        let version_str = segments.pop().unwrap();
        segments.pop();
        let version: i32 = version_str
            .parse()
            .map_err(|_| AppError::bad_request("invalid version"))?;
        let (path, key) = split_path_key(&segments)?;
        return Ok(SecretRest::Version { path, key, version });
    }

    let (path, key) = split_path_key(&segments)?;
    Ok(SecretRest::Secret { path, key })
}

fn split_path_key(segments: &[&str]) -> Result<(String, String), AppError> {
    if segments.len() < 2 {
        return Err(AppError::bad_request("path must include key"));
    }
    let key = segments[segments.len() - 1].to_string();
    let path = segments[..segments.len() - 1].join("/");
    Ok((path, key))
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

    let payload = encrypted_from_row(&row)?;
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
    let payload = encrypted_from_row(&row)?;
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
    validate_update(&payload)?;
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
    insert_version(&mut tx, secret_id, next_version, user_id, &encrypted).await?;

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

fn encrypted_from_row(row: &sqlx::postgres::PgRow) -> Result<EncryptedSecret, AppError> {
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

fn bytes_to_nonce(bytes: Vec<u8>) -> Result<[u8; 12], AppError> {
    if bytes.len() != 12 {
        return Err(AppError::internal("invalid nonce length"));
    }
    let mut out = [0u8; 12];
    out.copy_from_slice(&bytes);
    Ok(out)
}

async fn insert_version(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_create_requires_fields() {
        let err = validate_create(&CreateSecretRequest {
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
        let err = validate_update(&UpdateSecretRequest {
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
        let parsed = parse_secret_rest(rest).unwrap();
        match parsed {
            SecretRest::Versions { path, key } => {
                assert_eq!(path, "apps/payment");
                assert_eq!(key, "DATABASE_URL");
            }
            _ => panic!("unexpected parse"),
        }
    }
}
