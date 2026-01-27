use axum::{
    http::StatusCode,
    response::{Html, IntoResponse, Redirect},
};
use axum_extra::extract::CookieJar;
use base64::Engine;
use rand::RngCore;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use enigma_core::{auth::SESSION_COOKIE, error::AppError};

use crate::shared::{db, layout, models::PageContext, views};

const CSRF_COOKIE: &str = "csrf";

pub fn ensure_csrf_cookie(jar: CookieJar) -> (CookieJar, String) {
    if let Some(value) = jar
        .get(CSRF_COOKIE)
        .map(|cookie| cookie.value().to_string())
    {
        return (jar, value);
    }

    let mut token_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut token_bytes);
    let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token_bytes);

    let mut cookie = cookie::Cookie::new(CSRF_COOKIE, token.clone());
    cookie.set_http_only(true);
    cookie.set_same_site(cookie::SameSite::Lax);
    cookie.set_path("/");

    (jar.add(cookie), token)
}

pub fn validate_csrf(jar: &CookieJar, token: &str) -> Result<(), AppError> {
    let Some(cookie) = jar.get(CSRF_COOKIE) else {
        return Err(AppError::unauthorized("missing csrf cookie"));
    };
    if cookie.value() != token {
        return Err(AppError::forbidden("invalid csrf token"));
    }
    Ok(())
}

pub async fn session_user_id(pool: &PgPool, jar: &CookieJar) -> Result<Option<Uuid>, AppError> {
    let Some(cookie) = jar.get(SESSION_COOKIE) else {
        return Ok(None);
    };
    let Ok(session_id) = Uuid::parse_str(cookie.value()) else {
        return Ok(None);
    };

    let row = sqlx::query(
        "SELECT user_id FROM sessions WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(session_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| AppError::internal("failed to query session"))?;

    let row = match row {
        Some(row) => row,
        None => return Ok(None),
    };

    let user_id: Uuid = row
        .try_get("user_id")
        .map_err(|_| AppError::internal("failed to read session user"))?;
    Ok(Some(user_id))
}

pub async fn load_page_context(
    pool: &PgPool,
    jar: &CookieJar,
    active_project: Option<&str>,
) -> Result<PageContext, AppError> {
    let Some(user_id) = session_user_id(pool, jar).await? else {
        return Err(AppError::unauthorized("missing session"));
    };

    let user = db::load_user(pool, user_id).await?;
    let projects = db::list_projects(pool, user_id, user.is_admin).await?;
    let active = active_project.and_then(|slug| {
        projects
            .iter()
            .find(|project| project.slug == slug)
            .cloned()
    });

    Ok(PageContext {
        user,
        projects,
        active_project: active,
    })
}

pub fn ui_error_response(err: AppError, ctx: Option<&PageContext>) -> axum::response::Response {
    let (status, message) = (err.status(), err.message().to_string());
    let template = views::ErrorTemplate {
        base: layout::base_context("Error", ctx, None, Some(&message), None),
        message: message.clone(),
    };

    let body = match views::render_template(template) {
        Ok(content) => content,
        Err(_) => format!("<h1>Error</h1><p>{message}</p>"),
    };

    (status, Html(body)).into_response()
}

pub fn ui_login_or_error(err: AppError, ctx: Option<&PageContext>) -> axum::response::Response {
    if err.status() == StatusCode::UNAUTHORIZED {
        return Redirect::to("/ui/login").into_response();
    }
    ui_error_response(err, ctx)
}

pub fn enforce_password_change(ctx: &PageContext) -> Option<Redirect> {
    if ctx.user.must_change_password {
        Some(Redirect::to("/ui/onboarding"))
    } else {
        None
    }
}

pub fn redirect_if_onboarding(
    jar: &CookieJar,
    ctx: &PageContext,
) -> Option<axum::response::Response> {
    enforce_password_change(ctx).map(|redirect| (jar.clone(), redirect).into_response())
}
