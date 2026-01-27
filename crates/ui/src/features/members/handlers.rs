use axum::{
    Form, Router,
    extract::{Path, Query, State},
    response::{Html, IntoResponse, Redirect},
};
use axum_extra::extract::CookieJar;
use uuid::Uuid;

use enigma_core::state::AppState;

use crate::features::members::{
    models::{DeleteForm, MemberAddForm, MemberRoleForm},
    views::{MemberRowView, MembersTemplate},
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
        .route(
            "/ui/projects/{project}/members",
            axum::routing::get(members_page).post(member_add_submit),
        )
        .route(
            "/ui/projects/{project}/members/{user_id}",
            axum::routing::post(member_role_submit),
        )
        .route(
            "/ui/projects/{project}/members/{user_id}/remove",
            axum::routing::post(member_remove_submit),
        )
}

async fn members_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(project): Path<String>,
    Query(query): Query<ProjectQuery>,
) -> impl IntoResponse {
    let (jar, csrf) = ensure_csrf_cookie(jar);
    let ctx = match load_page_context(&state.pool, &jar, Some(&project)).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };
    if let Some(response) = redirect_if_onboarding(&jar, &ctx) {
        return response;
    }

    let members = match db::list_members(&state.pool, ctx.user.id, &project).await {
        Ok(members) => members,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    let rows = members
        .into_iter()
        .enumerate()
        .map(|(idx, member)| MemberRowView {
            email: member.email,
            update_url: format!("/ui/projects/{}/members/{}", project, member.user_id),
            remove_url: format!("/ui/projects/{}/members/{}/remove", project, member.user_id),
            role_options: layout::role_options(Some(member.role)),
            delay: idx * 60,
        })
        .collect::<Vec<_>>();

    let template = MembersTemplate {
        base: layout::base_context(
            format!("Members · {project}"),
            Some(&ctx),
            query.notice.as_deref(),
            query.error.as_deref(),
            Some(ActiveNav::Members),
        ),
        csrf,
        add_url: format!("/ui/projects/{project}/members"),
        add_role_options: layout::role_options(None),
        rows,
    };

    let body = match render_template(template) {
        Ok(body) => body,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    (jar, Html(body)).into_response()
}

async fn member_add_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(project): Path<String>,
    Form(payload): Form<MemberAddForm>,
) -> impl IntoResponse {
    if let Err(err) = validate_csrf(&jar, &payload.csrf_token) {
        return ui_error_response(err, None);
    }

    let ctx = match load_page_context(&state.pool, &jar, Some(&project)).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };
    if let Some(response) = redirect_if_onboarding(&jar, &ctx) {
        return response;
    }

    let result = db::add_member(
        &state.pool,
        ctx.user.id,
        &project,
        &payload.email,
        &payload.role,
    )
    .await;
    match result {
        Ok(()) => Redirect::to(&format!(
            "/ui/projects/{}/members?notice=Member%20added",
            project
        ))
        .into_response(),
        Err(err) => ui_error_response(err, Some(&ctx)),
    }
}

async fn member_role_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((project, user_id)): Path<(String, Uuid)>,
    Form(payload): Form<MemberRoleForm>,
) -> impl IntoResponse {
    if let Err(err) = validate_csrf(&jar, &payload.csrf_token) {
        return ui_error_response(err, None);
    }

    let ctx = match load_page_context(&state.pool, &jar, Some(&project)).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };
    if let Some(response) = redirect_if_onboarding(&jar, &ctx) {
        return response;
    }

    let result =
        db::update_member_role(&state.pool, ctx.user.id, &project, user_id, &payload.role).await;
    match result {
        Ok(()) => Redirect::to(&format!(
            "/ui/projects/{}/members?notice=Member%20updated",
            project
        ))
        .into_response(),
        Err(err) => ui_error_response(err, Some(&ctx)),
    }
}

async fn member_remove_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((project, user_id)): Path<(String, Uuid)>,
    Form(payload): Form<DeleteForm>,
) -> impl IntoResponse {
    if let Err(err) = validate_csrf(&jar, &payload.csrf_token) {
        return ui_error_response(err, None);
    }

    let ctx = match load_page_context(&state.pool, &jar, Some(&project)).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };
    if let Some(response) = redirect_if_onboarding(&jar, &ctx) {
        return response;
    }

    let result = db::remove_member(&state.pool, ctx.user.id, &project, user_id).await;
    match result {
        Ok(()) => Redirect::to(&format!(
            "/ui/projects/{}/members?notice=Member%20removed",
            project
        ))
        .into_response(),
        Err(err) => ui_error_response(err, Some(&ctx)),
    }
}
