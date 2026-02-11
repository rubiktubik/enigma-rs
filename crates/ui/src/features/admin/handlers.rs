use axum::{
    Form, Router,
    extract::{Query, State},
    response::{Html, IntoResponse, Redirect},
};
use axum_extra::extract::CookieJar;

use enigma_core::{error::AppError, state::AppState};

use crate::features::admin::{
    models::{AdminMemberAddForm, AdminProjectCreateForm, AdminUserCreateForm},
    views::{AdminProjectOptionView, AdminTemplate, AdminUserOptionView},
};
use crate::shared::{
    db,
    helpers::{
        ensure_csrf_cookie, load_page_context, redirect_if_onboarding, ui_error_response,
        ui_login_or_error, validate_csrf,
    },
    layout::{self, ActiveNav},
    models::ProjectQuery,
    views::render_template,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/ui/admin", axum::routing::get(admin_page))
        .route(
            "/ui/admin/users",
            axum::routing::post(admin_user_create_submit),
        )
        .route(
            "/ui/admin/projects",
            axum::routing::post(admin_project_create_submit),
        )
        .route(
            "/ui/admin/members",
            axum::routing::post(admin_member_add_submit),
        )
}

async fn admin_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<ProjectQuery>,
) -> impl IntoResponse {
    let (jar, csrf) = ensure_csrf_cookie(jar);
    let ctx = match load_page_context(&state.pool, &jar, None).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };
    if let Some(response) = redirect_if_onboarding(&jar, &ctx) {
        return response;
    }
    if !ctx.user.is_admin {
        return ui_error_response(AppError::forbidden("admin access required"), Some(&ctx));
    }

    let users = match db::list_all_users(&state.pool).await {
        Ok(users) => users
            .into_iter()
            .map(|(_, email)| AdminUserOptionView { email })
            .collect(),
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };
    let projects = match db::list_all_projects(&state.pool).await {
        Ok(projects) => projects
            .into_iter()
            .map(|(slug, name)| AdminProjectOptionView { slug, name })
            .collect(),
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    let template = AdminTemplate {
        base: layout::base_context(
            "Admin",
            Some(&ctx),
            query.notice.as_deref(),
            query.error.as_deref(),
            Some(ActiveNav::Admin),
        ),
        csrf,
        users,
        projects,
        role_options: layout::role_options(None),
    };

    let body = match render_template(template) {
        Ok(body) => body,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    (jar, Html(body)).into_response()
}

async fn admin_user_create_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(payload): Form<AdminUserCreateForm>,
) -> impl IntoResponse {
    if let Err(err) = validate_csrf(&jar, &payload.csrf_token) {
        return ui_error_response(err, None);
    }

    let ctx = match load_page_context(&state.pool, &jar, None).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };
    if let Some(response) = redirect_if_onboarding(&jar, &ctx) {
        return response;
    }
    if !ctx.user.is_admin {
        return ui_error_response(AppError::forbidden("admin access required"), Some(&ctx));
    }

    match db::create_user(&state.pool, &payload.email, &payload.temp_password).await {
        Ok(()) => Redirect::to("/ui/admin?notice=User%20created").into_response(),
        Err(err) => ui_error_response(err, Some(&ctx)),
    }
}

async fn admin_project_create_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(payload): Form<AdminProjectCreateForm>,
) -> impl IntoResponse {
    if let Err(err) = validate_csrf(&jar, &payload.csrf_token) {
        return ui_error_response(err, None);
    }

    let ctx = match load_page_context(&state.pool, &jar, None).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };
    if let Some(response) = redirect_if_onboarding(&jar, &ctx) {
        return response;
    }
    if !ctx.user.is_admin {
        return ui_error_response(AppError::forbidden("admin access required"), Some(&ctx));
    }

    match db::create_project(&state.pool, ctx.user.id, &payload.slug, &payload.name).await {
        Ok(()) => Redirect::to("/ui/admin?notice=Project%20created").into_response(),
        Err(err) => ui_error_response(err, Some(&ctx)),
    }
}

async fn admin_member_add_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(payload): Form<AdminMemberAddForm>,
) -> impl IntoResponse {
    if let Err(err) = validate_csrf(&jar, &payload.csrf_token) {
        return ui_error_response(err, None);
    }

    let ctx = match load_page_context(&state.pool, &jar, None).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };
    if let Some(response) = redirect_if_onboarding(&jar, &ctx) {
        return response;
    }
    if !ctx.user.is_admin {
        return ui_error_response(AppError::forbidden("admin access required"), Some(&ctx));
    }

    match db::admin_add_member(&state.pool, &payload.project, &payload.email, &payload.role).await {
        Ok(()) => Redirect::to("/ui/admin?notice=Member%20assigned").into_response(),
        Err(err) => ui_error_response(err, Some(&ctx)),
    }
}
