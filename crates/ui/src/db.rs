use std::str::FromStr;

use sqlx::{PgPool, Row};
use uuid::Uuid;

use enigma_core::{
    access::{ensure_owner_or_maintainer, ensure_write_role, require_project_role},
    api_keys::{generate_api_token, validate_scopes},
    auth::hash_password,
    crypto::{self, SecretAad},
    error::AppError,
    rbac::Role,
    secrets as core_secrets,
    state::AppState,
};

use crate::models::{
    ApiKeyCreateForm, ApiKeyRow, CreateSecretForm, MemberRow, ProjectSummary, SecretDetail,
    SecretFilter, SecretListRow, SecretVersionRow, UserContext,
};

const DATE_FORMAT: &str = "YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"";

pub async fn load_user(pool: &PgPool, user_id: Uuid) -> Result<UserContext, AppError> {
    let row = sqlx::query("SELECT email, is_admin, must_change_password FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .map_err(|_| AppError::internal("failed to load user"))?;

    let row = row.ok_or_else(|| AppError::unauthorized("user not found"))?;
    let email: String = row
        .try_get("email")
        .map_err(|_| AppError::internal("failed to read email"))?;
    let is_admin: bool = row
        .try_get("is_admin")
        .map_err(|_| AppError::internal("failed to read admin flag"))?;
    let must_change_password: bool = row
        .try_get("must_change_password")
        .map_err(|_| AppError::internal("failed to read password flag"))?;

    Ok(UserContext {
        id: user_id,
        email,
        is_admin,
        must_change_password,
    })
}

pub async fn list_projects(
    pool: &PgPool,
    user_id: Uuid,
    is_admin: bool,
) -> Result<Vec<ProjectSummary>, AppError> {
    if is_admin {
        let rows = sqlx::query("SELECT slug, name FROM projects ORDER BY name")
            .fetch_all(pool)
            .await
            .map_err(|_| AppError::internal("failed to load projects"))?;
        return Ok(rows
            .into_iter()
            .map(|row| ProjectSummary {
                slug: row.get("slug"),
                name: row.get("name"),
                role: Role::Admin,
            })
            .collect());
    }

    let rows = sqlx::query(
        "SELECT p.slug, p.name, pm.role FROM projects p \
         JOIN project_members pm ON pm.project_id = p.id \
         WHERE pm.user_id = $1 ORDER BY p.name",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(|_| AppError::internal("failed to load projects"))?;

    rows.into_iter()
        .map(|row| {
            let role_str: String = row
                .try_get("role")
                .map_err(|_| AppError::internal("failed to read role"))?;
            let role = Role::from_str(&role_str).map_err(|_| AppError::internal("invalid role"))?;
            Ok(ProjectSummary {
                slug: row.get("slug"),
                name: row.get("name"),
                role,
            })
        })
        .collect()
}

pub async fn list_secrets(
    pool: &PgPool,
    user_id: Uuid,
    project: &str,
    env: &str,
    filter: &SecretFilter,
) -> Result<Vec<SecretListRow>, AppError> {
    let (project_id, _) = require_project_role(pool, project, user_id).await?;

    let mut query = String::from(
        "SELECT path, key, latest_version, \
         to_char(updated_at at time zone 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') as updated_at \
         FROM secrets WHERE project_id = $1 AND env = $2 AND deleted_at IS NULL",
    );
    let mut params: Vec<String> = Vec::new();

    if let Some(path) = filter.path.as_ref().filter(|value| !value.is_empty()) {
        query.push_str(" AND path = $3");
        params.push(path.clone());
    }
    if let Some(key) = filter.key.as_ref().filter(|value| !value.is_empty()) {
        query.push_str(if params.is_empty() {
            " AND key ILIKE $3"
        } else {
            " AND key ILIKE $4"
        });
        params.push(format!("%{}%", key));
    }

    query.push_str(" ORDER BY path, key");

    let mut sql = sqlx::query(&query).bind(project_id).bind(env);
    for param in params {
        sql = sql.bind(param);
    }

    let rows = sql
        .fetch_all(pool)
        .await
        .map_err(|_| AppError::internal("failed to list secrets"))?;

    Ok(rows
        .into_iter()
        .map(|row| SecretListRow {
            path: row.get("path"),
            key: row.get("key"),
            latest_version: row.get("latest_version"),
            updated_at: row.get("updated_at"),
        })
        .collect())
}

pub async fn load_secret_latest(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
) -> Result<SecretDetail, AppError> {
    let (project_id, _) = require_project_role(&state.pool, project, user_id).await?;
    let row = sqlx::query(
        "SELECT s.id as secret_id, s.latest_version, sv.ciphertext, sv.nonce, sv.enc_dek, \
             sv.dek_nonce, sv.kek_id, \
             to_char(sv.created_at at time zone 'utc', $5) as created_at \
         FROM secrets s \
         JOIN secret_versions sv ON sv.secret_id = s.id AND sv.version = s.latest_version \
         WHERE s.project_id = $1 AND s.env = $2 AND s.path = $3 AND s.key = $4 AND s.deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(env)
    .bind(path)
    .bind(key)
    .bind(DATE_FORMAT)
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
    let value =
        String::from_utf8(plaintext).map_err(|_| AppError::internal("invalid secret encoding"))?;

    let created_at: String = row
        .try_get("created_at")
        .map_err(|_| AppError::internal("failed to read timestamp"))?;

    Ok(SecretDetail {
        value,
        version: latest_version,
        created_at,
    })
}

pub async fn load_secret_version(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
    version: i32,
) -> Result<SecretDetail, AppError> {
    let (project_id, _) = require_project_role(&state.pool, project, user_id).await?;
    let row = sqlx::query(
        "SELECT s.id as secret_id, sv.ciphertext, sv.nonce, sv.enc_dek, sv.dek_nonce, sv.kek_id, \
            to_char(sv.created_at at time zone 'utc', $6) as created_at \
         FROM secrets s \
         JOIN secret_versions sv ON sv.secret_id = s.id AND sv.version = $5 \
         WHERE s.project_id = $1 AND s.env = $2 AND s.path = $3 AND s.key = $4 AND s.deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(env)
    .bind(path)
    .bind(key)
    .bind(version)
    .bind(DATE_FORMAT)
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

    Ok(SecretDetail {
        value,
        version,
        created_at,
    })
}

pub async fn list_versions(
    pool: &PgPool,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
) -> Result<Vec<SecretVersionRow>, AppError> {
    let (project_id, _) = require_project_role(pool, project, user_id).await?;
    let row = sqlx::query(
        "SELECT id FROM secrets \
         WHERE project_id = $1 AND env = $2 AND path = $3 AND key = $4 AND deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(env)
    .bind(path)
    .bind(key)
    .fetch_optional(pool)
    .await
    .map_err(|_| AppError::internal("failed to load secret"))?;

    let row = row.ok_or_else(|| AppError::not_found("secret not found"))?;
    let secret_id: Uuid = row
        .try_get("id")
        .map_err(|_| AppError::internal("failed to read secret id"))?;

    let rows = sqlx::query(
        "SELECT version, created_by, to_char(created_at at time zone 'utc', $2) as created_at \
         FROM secret_versions WHERE secret_id = $1 ORDER BY version DESC",
    )
    .bind(secret_id)
    .bind(DATE_FORMAT)
    .fetch_all(pool)
    .await
    .map_err(|_| AppError::internal("failed to list versions"))?;

    Ok(rows
        .into_iter()
        .map(|row| SecretVersionRow {
            version: row.get("version"),
            created_by: row.get("created_by"),
            created_at: row.get("created_at"),
        })
        .collect())
}

pub async fn create_secret(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    payload: &CreateSecretForm,
) -> Result<(), AppError> {
    if payload.path.trim().is_empty() || payload.key.trim().is_empty() {
        return Err(AppError::unprocessable("path and key are required"));
    }
    if payload.value.is_empty() {
        return Err(AppError::unprocessable("value is required"));
    }

    let (project_id, role) = require_project_role(&state.pool, project, user_id).await?;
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
    .bind(env)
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
    .bind(env)
    .bind(&payload.path)
    .bind(&payload.key)
    .execute(&mut *tx)
    .await
    .map_err(|_| AppError::internal("failed to create secret"))?;

    let secret_id_str = secret_id.to_string();
    let aad = SecretAad {
        project_slug: project,
        env,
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
    Ok(())
}

pub async fn update_secret(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
    value: Option<String>,
) -> Result<(), AppError> {
    let Some(value) = value else {
        return Err(AppError::unprocessable("value is required"));
    };
    if value.is_empty() {
        return Err(AppError::unprocessable("value is required"));
    }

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
    let encrypted = crypto::encrypt(value.as_bytes(), &aad, &state.keks)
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
    Ok(())
}

pub async fn delete_secret(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
) -> Result<(), AppError> {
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

    Ok(())
}

pub async fn list_members(
    pool: &PgPool,
    user_id: Uuid,
    project: &str,
) -> Result<Vec<MemberRow>, AppError> {
    let (project_id, _) = require_project_role(pool, project, user_id).await?;
    let rows = sqlx::query(
        "SELECT u.id, u.email, pm.role FROM project_members pm \
         JOIN users u ON u.id = pm.user_id \
         WHERE pm.project_id = $1 ORDER BY u.email",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await
    .map_err(|_| AppError::internal("failed to list members"))?;

    rows.into_iter()
        .map(|row| {
            let role_str: String = row
                .try_get("role")
                .map_err(|_| AppError::internal("failed to read role"))?;
            let role = Role::from_str(&role_str).map_err(|_| AppError::internal("invalid role"))?;
            Ok(MemberRow {
                user_id: row.get("id"),
                email: row.get("email"),
                role,
            })
        })
        .collect()
}

pub async fn add_member(
    pool: &PgPool,
    actor_id: Uuid,
    project: &str,
    email: &str,
    role: &str,
) -> Result<(), AppError> {
    let (project_id, actor_role) = require_project_role(pool, project, actor_id).await?;
    if actor_role != Role::Owner && actor_role != Role::Admin {
        return Err(AppError::forbidden("only owners can add members"));
    }

    let role = Role::from_str(role).map_err(|_| AppError::unprocessable("invalid role"))?;
    if role == Role::Admin {
        return Err(AppError::unprocessable("invalid role"));
    }

    let row = sqlx::query("SELECT id FROM users WHERE email = $1")
        .bind(email)
        .fetch_optional(pool)
        .await
        .map_err(|_| AppError::internal("failed to find user"))?;

    let row = row.ok_or_else(|| AppError::not_found("user not found"))?;
    let user_id: Uuid = row
        .try_get("id")
        .map_err(|_| AppError::internal("failed to read user id"))?;

    sqlx::query(
        "INSERT INTO project_members (project_id, user_id, role) \
         VALUES ($1, $2, $3) ON CONFLICT (project_id, user_id) DO UPDATE SET role = excluded.role",
    )
    .bind(project_id)
    .bind(user_id)
    .bind(role.as_str())
    .execute(pool)
    .await
    .map_err(|_| AppError::internal("failed to add member"))?;

    Ok(())
}

pub async fn update_member_role(
    pool: &PgPool,
    actor_id: Uuid,
    project: &str,
    user_id: Uuid,
    role: &str,
) -> Result<(), AppError> {
    let (project_id, actor_role) = require_project_role(pool, project, actor_id).await?;
    if actor_role != Role::Owner && actor_role != Role::Admin {
        return Err(AppError::forbidden("only owners can update roles"));
    }

    let role = Role::from_str(role).map_err(|_| AppError::unprocessable("invalid role"))?;
    if role == Role::Admin {
        return Err(AppError::unprocessable("invalid role"));
    }

    let result =
        sqlx::query("UPDATE project_members SET role = $1 WHERE project_id = $2 AND user_id = $3")
            .bind(role.as_str())
            .bind(project_id)
            .bind(user_id)
            .execute(pool)
            .await
            .map_err(|_| AppError::internal("failed to update member"))?;

    if result.rows_affected() == 0 {
        return Err(AppError::not_found("member not found"));
    }

    Ok(())
}

pub async fn remove_member(
    pool: &PgPool,
    actor_id: Uuid,
    project: &str,
    user_id: Uuid,
) -> Result<(), AppError> {
    let (project_id, actor_role) = require_project_role(pool, project, actor_id).await?;
    if actor_role != Role::Owner && actor_role != Role::Admin {
        return Err(AppError::forbidden("only owners can remove members"));
    }

    let result = sqlx::query("DELETE FROM project_members WHERE project_id = $1 AND user_id = $2")
        .bind(project_id)
        .bind(user_id)
        .execute(pool)
        .await
        .map_err(|_| AppError::internal("failed to remove member"))?;

    if result.rows_affected() == 0 {
        return Err(AppError::not_found("member not found"));
    }

    Ok(())
}

pub async fn list_api_keys(
    pool: &PgPool,
    user_id: Uuid,
    project: &str,
) -> Result<Vec<ApiKeyRow>, AppError> {
    let (project_id, _) = require_project_role(pool, project, user_id).await?;

    let rows = sqlx::query(
        "SELECT id, name, scopes, \
            to_char(created_at at time zone 'utc', $2) as created_at, \
            CASE WHEN expires_at IS NULL THEN NULL ELSE to_char(expires_at at time zone 'utc', $2) END as expires_at, \
            CASE WHEN last_used_at IS NULL THEN NULL ELSE to_char(last_used_at at time zone 'utc', $2) END as last_used_at \
         FROM api_keys WHERE project_id = $1 ORDER BY created_at DESC",
    )
    .bind(project_id)
    .bind(DATE_FORMAT)
    .fetch_all(pool)
    .await
    .map_err(|_| AppError::internal("failed to list api keys"))?;

    Ok(rows
        .into_iter()
        .map(|row| ApiKeyRow {
            id: row.get("id"),
            name: row.get("name"),
            scopes: row.get("scopes"),
            created_at: row.get("created_at"),
            expires_at: row.get("expires_at"),
            last_used_at: row.get("last_used_at"),
        })
        .collect())
}

pub async fn create_api_key(
    pool: &PgPool,
    user_id: Uuid,
    project: &str,
    payload: ApiKeyCreateForm,
) -> Result<String, AppError> {
    let (project_id, role) = require_project_role(pool, project, user_id).await?;
    ensure_owner_or_maintainer(role)?;

    let scopes = payload.scopes.unwrap_or_default();
    validate_scopes(&scopes)?;
    if payload.name.trim().is_empty() {
        return Err(AppError::unprocessable("name is required"));
    }

    let (id, token, hash) = generate_api_token()?;

    sqlx::query(
        "INSERT INTO api_keys (id, project_id, created_by, name, token_hash, scopes, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz)",
    )
    .bind(id)
    .bind(project_id)
    .bind(user_id)
    .bind(payload.name)
    .bind(hash.into_bytes())
    .bind(scopes)
    .bind(payload.expires_at)
    .execute(pool)
    .await
    .map_err(|_| AppError::internal("failed to create api key"))?;

    Ok(token)
}

pub async fn delete_api_key(
    pool: &PgPool,
    user_id: Uuid,
    project: &str,
    key_id: Uuid,
) -> Result<(), AppError> {
    let (project_id, role) = require_project_role(pool, project, user_id).await?;
    ensure_owner_or_maintainer(role)?;

    let result = sqlx::query("DELETE FROM api_keys WHERE id = $1 AND project_id = $2")
        .bind(key_id)
        .bind(project_id)
        .execute(pool)
        .await
        .map_err(|_| AppError::internal("failed to delete api key"))?;

    if result.rows_affected() == 0 {
        return Err(AppError::not_found("api key not found"));
    }

    Ok(())
}

pub async fn update_password(pool: &PgPool, user_id: Uuid, password: &str) -> Result<(), AppError> {
    let password_hash = hash_password(password)?;
    let result = sqlx::query(
        "UPDATE users SET password_hash = $1, must_change_password = false WHERE id = $2",
    )
    .bind(password_hash)
    .bind(user_id)
    .execute(pool)
    .await
    .map_err(|_| AppError::internal("failed to update password"))?;

    if result.rows_affected() == 0 {
        return Err(AppError::not_found("user not found"));
    }

    Ok(())
}

pub async fn list_all_users(pool: &PgPool) -> Result<Vec<(Uuid, String)>, AppError> {
    let rows = sqlx::query("SELECT id, email FROM users ORDER BY email")
        .fetch_all(pool)
        .await
        .map_err(|_| AppError::internal("failed to load users"))?;

    Ok(rows
        .into_iter()
        .map(|row| (row.get("id"), row.get("email")))
        .collect())
}

pub async fn list_all_projects(pool: &PgPool) -> Result<Vec<(String, String)>, AppError> {
    let rows = sqlx::query("SELECT slug, name FROM projects ORDER BY name")
        .fetch_all(pool)
        .await
        .map_err(|_| AppError::internal("failed to load projects"))?;

    Ok(rows
        .into_iter()
        .map(|row| (row.get("slug"), row.get("name")))
        .collect())
}

pub async fn create_user(pool: &PgPool, email: &str, temp_password: &str) -> Result<(), AppError> {
    if email.trim().is_empty() || temp_password.trim().is_empty() {
        return Err(AppError::unprocessable("email and password are required"));
    }

    let password_hash = hash_password(temp_password)?;
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, created_at, is_admin, must_change_password) \
         VALUES (gen_random_uuid(), $1, $2, now(), false, true)",
    )
    .bind(email)
    .bind(password_hash)
    .execute(pool)
    .await
    .map_err(|_| AppError::internal("failed to create user"))?;

    Ok(())
}

pub async fn create_project(
    pool: &PgPool,
    actor_id: Uuid,
    slug: &str,
    name: &str,
) -> Result<(), AppError> {
    if slug.trim().is_empty() || name.trim().is_empty() {
        return Err(AppError::unprocessable("slug and name are required"));
    }

    let mut tx = pool
        .begin()
        .await
        .map_err(|_| AppError::internal("failed to start transaction"))?;

    let project_id: Uuid = sqlx::query(
        "INSERT INTO projects (id, slug, name, created_at) \
         VALUES (gen_random_uuid(), $1, $2, now()) RETURNING id",
    )
    .bind(slug)
    .bind(name)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| AppError::internal("failed to create project"))?
    .get("id");

    let _ = sqlx::query(
        "INSERT INTO project_members (project_id, user_id, role) \
         VALUES ($1, $2, 'owner') ON CONFLICT DO NOTHING",
    )
    .bind(project_id)
    .bind(actor_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| AppError::internal("failed to attach owner"))?;

    tx.commit()
        .await
        .map_err(|_| AppError::internal("failed to commit project"))?;
    Ok(())
}

pub async fn admin_add_member(
    pool: &PgPool,
    project: &str,
    email: &str,
    role: &str,
) -> Result<(), AppError> {
    let role = Role::from_str(role).map_err(|_| AppError::unprocessable("invalid role"))?;
    if role == Role::Admin {
        return Err(AppError::unprocessable("invalid role"));
    }

    let row = sqlx::query("SELECT id FROM projects WHERE slug = $1")
        .bind(project)
        .fetch_optional(pool)
        .await
        .map_err(|_| AppError::internal("failed to load project"))?;
    let row = row.ok_or_else(|| AppError::not_found("project not found"))?;
    let project_id: Uuid = row
        .try_get("id")
        .map_err(|_| AppError::internal("failed to read project id"))?;

    let row = sqlx::query("SELECT id FROM users WHERE email = $1")
        .bind(email)
        .fetch_optional(pool)
        .await
        .map_err(|_| AppError::internal("failed to load user"))?;
    let row = row.ok_or_else(|| AppError::not_found("user not found"))?;
    let user_id: Uuid = row
        .try_get("id")
        .map_err(|_| AppError::internal("failed to read user id"))?;

    sqlx::query(
        "INSERT INTO project_members (project_id, user_id, role) \
         VALUES ($1, $2, $3) ON CONFLICT (project_id, user_id) DO UPDATE SET role = excluded.role",
    )
    .bind(project_id)
    .bind(user_id)
    .bind(role.as_str())
    .execute(pool)
    .await
    .map_err(|_| AppError::internal("failed to update membership"))?;

    Ok(())
}
