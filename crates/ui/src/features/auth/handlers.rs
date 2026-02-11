use axum::{
    Form, Router,
    extract::{Query, State},
    response::{Html, IntoResponse, Redirect},
};
use axum_extra::extract::CookieJar;
use uuid::Uuid;

use enigma_core::{auth, state::AppState};

use crate::features::auth::{models::LoginForm, views::LoginTemplate};
use crate::shared::{
    db,
    helpers::{ensure_csrf_cookie, ui_error_response, validate_csrf},
    layout,
    models::ProjectQuery,
    views::render_template,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/ui/login",
            axum::routing::get(login_page).post(login_submit),
        )
        .route("/ui/logout", axum::routing::post(logout_submit))
}

async fn login_page(jar: CookieJar, Query(query): Query<ProjectQuery>) -> impl IntoResponse {
    let (jar, csrf) = ensure_csrf_cookie(jar);

    let template = LoginTemplate {
        base: layout::base_context(
            "Login",
            None,
            query.notice.as_deref(),
            query.error.as_deref(),
            None,
        ),
        csrf,
    };

    let body = match render_template(template) {
        Ok(body) => body,
        Err(err) => return ui_error_response(err, None),
    };

    (jar, Html(body)).into_response()
}

async fn login_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(payload): Form<LoginForm>,
) -> impl IntoResponse {
    if let Err(err) = validate_csrf(&jar, &payload.csrf_token) {
        return ui_error_response(err, None);
    }

    let login = match auth::login_user(&state.pool, &payload.email, &payload.password).await {
        Ok(login) => login,
        Err(err) if err.status() == axum::http::StatusCode::UNAUTHORIZED => {
            let redirect = "/ui/login?error=Invalid%20credentials";
            return Redirect::to(redirect).into_response();
        }
        Err(err) if err.status() == axum::http::StatusCode::FORBIDDEN => {
            let redirect = "/ui/login?error=Account%20disabled";
            return Redirect::to(redirect).into_response();
        }
        Err(err) => return ui_error_response(err, None),
    };

    let jar = jar.add(login.cookie);
    let user = match db::load_user(&state.pool, login.user_id).await {
        Ok(user) => user,
        Err(err) => return ui_error_response(err, None),
    };
    if user.must_change_password {
        return (jar, Redirect::to("/ui/onboarding")).into_response();
    }
    (jar, Redirect::to("/ui/projects")).into_response()
}

async fn logout_submit(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    let Some(cookie) = jar.get(auth::SESSION_COOKIE) else {
        return (jar, Redirect::to("/ui/login")).into_response();
    };

    if let Ok(session_id) = Uuid::parse_str(cookie.value()) {
        let _ = sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1")
            .bind(session_id)
            .execute(&state.pool)
            .await;
    }

    let jar = jar.remove(cookie::Cookie::from(auth::SESSION_COOKIE));
    (jar, Redirect::to("/ui/login?notice=Signed%20out")).into_response()
}
