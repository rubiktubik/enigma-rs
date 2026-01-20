use std::time::Duration;

use axum::{
    Router,
    extract::{FromRequestParts, State},
    http::{HeaderName, Request, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post},
};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower_http::{
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};
use tracing::warn;

use crate::{api_keys, auth, error::AppError, eso, secrets, ui};

const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub keks: crate::crypto::KekStore,
}

#[derive(Debug, Clone)]
struct RequestId(String);

impl<S> FromRequestParts<S> for RequestId
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let request_id = parts
            .headers
            .get(&REQUEST_ID_HEADER)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("unknown")
            .to_string();
        Ok(Self(request_id))
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route(
            "/api/v1/external-secrets/{project}/{env}/{*path}",
            get(eso::fetch_external_secret),
        )
        .route(
            "/api/v1/projects/{project}/api-keys",
            post(api_keys::create_api_key).get(api_keys::list_api_keys),
        )
        .route(
            "/api/v1/projects/{project}/api-keys/{id}",
            delete(api_keys::delete_api_key),
        )
        .route(
            "/api/v1/projects/{project}/envs/{env}/secrets",
            get(secrets::list_secrets).post(secrets::create_secret),
        )
        .route(
            "/api/v1/projects/{project}/envs/{env}/secrets/{*rest}",
            get(secrets::get_secret)
                .put(secrets::update_secret)
                .delete(secrets::delete_secret),
        )
        .merge(ui::router())
        .with_state(state)
        .layer(
            TraceLayer::new_for_http().make_span_with(|req: &Request<_>| {
                let request_id = req
                    .headers()
                    .get(&REQUEST_ID_HEADER)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("-");
                tracing::info_span!(
                    "http_request",
                    method = %req.method(),
                    uri = %req.uri(),
                    request_id = %request_id
                )
            }),
        )
        .layer(SetRequestIdLayer::new(
            REQUEST_ID_HEADER,
            MakeRequestUuid::default(),
        ))
        .layer(PropagateRequestIdLayer::new(REQUEST_ID_HEADER))
}

pub async fn create_pool(database_url: &str) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .acquire_timeout(Duration::from_secs(5))
        .max_connections(5)
        .connect(database_url)
        .await
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn readyz(
    State(state): State<AppState>,
    RequestId(request_id): RequestId,
) -> Result<impl IntoResponse, AppError> {
    if let Err(err) = sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&state.pool)
        .await
    {
        warn!(error = %err, "readyz failed");
        return Err(AppError::service_unavailable("database not ready").with_request_id(request_id));
    }

    Ok((StatusCode::OK, "ok"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use base64::Engine;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn test_keks() -> crate::crypto::KekStore {
        let key = base64::engine::general_purpose::STANDARD.encode(vec![7u8; 32]);
        crate::crypto::KekStore::from_parts("k1".to_string(), key, vec![]).unwrap()
    }

    #[tokio::test]
    async fn healthz_returns_ok() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://localhost/test")
            .expect("pool");
        let app = build_router(AppState {
            pool,
            keks: test_keks(),
        });

        let request = axum::http::Request::builder()
            .uri("/healthz")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"ok");
    }

    #[tokio::test]
    async fn readyz_returns_service_unavailable_when_db_unreachable() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://localhost:9/invalid")
            .expect("pool");
        let app = build_router(AppState {
            pool,
            keks: test_keks(),
        });

        let request = axum::http::Request::builder()
            .uri("/readyz")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
