use axum::{
    Json,
    extract::{Query, State},
    response::IntoResponse,
};
use serde::Serialize;
use sqlx::Row;

use enigma_core::{
    auth::ApiKeyAuth,
    crypto::{self, SecretAad},
    error::AppError,
    rbac::{self, SCOPE_ESO_READ},
    secrets as core_secrets,
    state::AppState,
};

#[derive(Debug, Serialize)]
struct EsoFetchResponse {
    value: String,
    version: i32,
}

#[derive(Debug, serde::Deserialize)]
pub struct EsoFetchQuery {
    #[serde(rename = "ref")]
    pub r#ref: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct EsoFetchBody {
    pub r#ref: String,
}

pub async fn fetch_external_secret_query(
    State(state): State<AppState>,
    auth: ApiKeyAuth,
    Query(query): Query<EsoFetchQuery>,
) -> Result<axum::response::Response, AppError> {
    let (project, env, path, key) = parse_ref(&query.r#ref)?;
    fetch_secret(&state, auth, project, env, path, key).await
}

pub async fn fetch_external_secret_body(
    State(state): State<AppState>,
    auth: ApiKeyAuth,
    Json(body): Json<EsoFetchBody>,
) -> Result<axum::response::Response, AppError> {
    let (project, env, path, key) = parse_ref(&body.r#ref)?;
    fetch_secret(&state, auth, project, env, path, key).await
}

async fn fetch_secret(
    state: &AppState,
    auth: ApiKeyAuth,
    project: String,
    env: String,
    path: String,
    key: String,
) -> Result<axum::response::Response, AppError> {
    rbac::ensure_scope(&auth, SCOPE_ESO_READ)?;

    let project_row = sqlx::query("SELECT id FROM projects WHERE slug = $1")
        .bind(&project)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| AppError::internal("failed to load project"))?;
    let project_row = project_row.ok_or_else(|| AppError::not_found("project not found"))?;
    let project_id: uuid::Uuid = project_row
        .try_get("id")
        .map_err(|_| AppError::internal("failed to read project id"))?;
    if project_id != auth.project_id {
        return Err(AppError::forbidden("api key not allowed for project"));
    }

    let row = sqlx::query(
        "SELECT s.id as secret_id, s.latest_version, sv.ciphertext, sv.nonce, sv.enc_dek, \
             sv.dek_nonce, sv.kek_id \
         FROM secrets s \
         JOIN secret_versions sv ON sv.secret_id = s.id AND sv.version = s.latest_version \
         WHERE s.project_id = $1 AND s.env = $2 AND s.path = $3 AND s.key = $4 AND s.deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(&env)
    .bind(&path)
    .bind(&key)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| AppError::internal("failed to load secret"))?;

    let row = row.ok_or_else(|| AppError::not_found("secret not found"))?;
    let secret_id: uuid::Uuid = row
        .try_get("secret_id")
        .map_err(|_| AppError::internal("failed to read secret id"))?;
    let latest_version: i32 = row
        .try_get("latest_version")
        .map_err(|_| AppError::internal("failed to read version"))?;

    let payload = core_secrets::encrypted_from_row(&row)?;
    let secret_id_str = secret_id.to_string();
    let aad = SecretAad {
        project_slug: &project,
        env: &env,
        path: &path,
        key: &key,
        version: latest_version as u64,
        secret_id: &secret_id_str,
    };
    let plaintext = crypto::decrypt(&payload, &aad, &state.keks)
        .map_err(|_| AppError::internal("failed to decrypt secret"))?;
    let value =
        String::from_utf8(plaintext).map_err(|_| AppError::internal("invalid secret encoding"))?;

    let _ = sqlx::query("UPDATE api_keys SET last_used_at = now() WHERE id = $1")
        .bind(auth.id)
        .execute(&state.pool)
        .await;

    Ok(Json(EsoFetchResponse {
        value,
        version: latest_version,
    })
    .into_response())
}

fn parse_ref(reference: &str) -> Result<(String, String, String, String), AppError> {
    let segments = reference
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    if segments.len() < 4 {
        return Err(AppError::bad_request(
            "ref must be <project>/<env>/<path>/<key>",
        ));
    }
    let project = segments[0].to_string();
    let env = segments[1].to_string();
    let key = segments.last().unwrap().to_string();
    let path = segments[2..segments.len() - 1].join("/");
    if path.is_empty() {
        return Err(AppError::bad_request("ref must include path segments"));
    }
    Ok((project, env, path, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Query, State};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use base64::Engine;
    use enigma_core::crypto::KekStore;
    use uuid::Uuid;

    #[tokio::test]
    async fn fetch_requires_eso_scope() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost/test")
            .expect("pool");
        let keks = KekStore::from_parts(
            "k1".to_string(),
            base64::engine::general_purpose::STANDARD.encode(vec![7u8; 32]),
            vec![],
        )
        .unwrap();
        let state = AppState { pool, keks };
        let auth = ApiKeyAuth {
            id: Uuid::new_v4(),
            project_id: Uuid::new_v4(),
            scopes: vec![],
        };

        let result = fetch_external_secret_query(
            State(state),
            auth,
            Query(EsoFetchQuery {
                r#ref: "proj/dev/apps/payment/DATABASE_URL".to_string(),
            }),
        )
        .await;
        assert!(result.is_err());
        let err = result.err().unwrap();
        assert_eq!(err.into_response().status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn parse_ref_requires_full_ref() {
        let err = parse_ref("proj/dev/KEY").unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);
    }
}
