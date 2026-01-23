use axum::{extract::{Path, State}, response::IntoResponse};

use enigma_core::{
    auth::ApiKeyAuth,
    error::AppError,
    rbac::{self, SCOPE_ESO_READ},
    state::AppState,
};

pub async fn fetch_external_secret(
    State(_state): State<AppState>,
    auth: ApiKeyAuth,
    Path((project, env, path)): Path<(String, String, String)>,
) -> Result<impl IntoResponse, AppError> {
    rbac::ensure_scope(&auth, SCOPE_ESO_READ)?;
    let (_path, _key) = parse_path_and_key(&path)?;

    let _ = (project, env);
    Ok(AppError::not_implemented("ESO fetch not implemented yet").into_response())
}

fn parse_path_and_key(path: &str) -> Result<(String, String), AppError> {
    let mut segments = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    if segments.len() < 2 {
        return Err(AppError::bad_request("path must include key segment"));
    }
    let key = segments.pop().unwrap().to_string();
    let path = segments.join("/");
    Ok((path, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Path, State};
    use axum::response::IntoResponse;
    use axum::http::StatusCode;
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

        let result = fetch_external_secret(
            State(state),
            auth,
            Path((
                "proj".to_string(),
                "dev".to_string(),
                "apps/payment/DATABASE_URL".to_string(),
            )),
        )
        .await;
        assert!(result.is_err());
        let err = result.err().unwrap();
        assert_eq!(err.into_response().status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn parse_path_requires_key_segment() {
        let err = parse_path_and_key("onlypath").unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);
    }
}
