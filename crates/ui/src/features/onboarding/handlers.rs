use axum::{
    Form, Router,
    extract::{Query, State},
    response::{Html, IntoResponse, Redirect},
};
use axum_extra::extract::CookieJar;

use enigma_core::state::AppState;

use crate::features::onboarding::{models::PasswordChangeForm, views::OnboardingTemplate};
use crate::shared::{
    db,
    helpers::{
        ensure_csrf_cookie, load_page_context, ui_error_response, ui_login_or_error, validate_csrf,
    },
    layout,
    models::ProjectQuery,
    views::render_template,
};

pub fn router() -> Router<AppState> {
    Router::new().route(
        "/ui/onboarding",
        axum::routing::get(onboarding_page).post(onboarding_submit),
    )
}

async fn onboarding_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<ProjectQuery>,
) -> impl IntoResponse {
    let (jar, csrf) = ensure_csrf_cookie(jar);
    let ctx = match load_page_context(&state.pool, &jar, None).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };

    if !ctx.user.must_change_password {
        return (jar, Redirect::to("/ui/projects")).into_response();
    }

    let template = OnboardingTemplate {
        base: layout::base_context(
            "Set password",
            Some(&ctx),
            query.notice.as_deref(),
            query.error.as_deref(),
            None,
        ),
        csrf,
    };

    let body = match render_template(template) {
        Ok(body) => body,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    (jar, Html(body)).into_response()
}

async fn onboarding_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(payload): Form<PasswordChangeForm>,
) -> impl IntoResponse {
    if let Err(err) = validate_csrf(&jar, &payload.csrf_token) {
        return ui_error_response(err, None);
    }

    let ctx = match load_page_context(&state.pool, &jar, None).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };

    if payload.password.trim().is_empty() {
        return Redirect::to("/ui/onboarding?error=Password%20is%20required").into_response();
    }
    if payload.password != payload.password_confirm {
        return Redirect::to("/ui/onboarding?error=Passwords%20do%20not%20match").into_response();
    }

    match db::update_password(&state.pool, ctx.user.id, &payload.password).await {
        Ok(()) => Redirect::to("/ui/projects?notice=Password%20updated").into_response(),
        Err(err) => ui_error_response(err, Some(&ctx)),
    }
}
