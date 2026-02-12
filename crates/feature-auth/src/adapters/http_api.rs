use axum::{Json, Router, extract::State, response::IntoResponse, routing::post};
use axum_extra::extract::CookieJar;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use enigma_core::{error::AppError, state::AppState};

use crate::application::{SESSION_COOKIE, login_user};

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub user_id: Uuid,
}

pub fn router_api() -> Router<AppState> {
    Router::new()
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/logout", post(logout))
}

pub async fn login(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(payload): Json<LoginRequest>,
) -> Result<impl IntoResponse, AppError> {
    let login = login_user(&state.pool, &payload.email, &payload.password).await?;
    let jar = jar.add(login.cookie);
    Ok((
        jar,
        Json(LoginResponse {
            user_id: login.user_id,
        }),
    ))
}

pub async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<impl IntoResponse, AppError> {
    let Some(cookie) = jar.get(SESSION_COOKIE) else {
        return Ok((jar, axum::http::StatusCode::NO_CONTENT));
    };

    if let Ok(session_id) = Uuid::parse_str(cookie.value()) {
        let _ = sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1")
            .bind(session_id)
            .execute(&state.pool)
            .await;
    }

    let jar = jar.remove(cookie::Cookie::from(SESSION_COOKIE));
    Ok((jar, axum::http::StatusCode::NO_CONTENT))
}
