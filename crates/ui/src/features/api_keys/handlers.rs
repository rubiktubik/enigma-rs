use axum::{
    Form, Router,
    extract::{Path, Query, State},
    response::{Html, IntoResponse, Redirect},
};
use axum_extra::extract::CookieJar;
use datastar::axum::ReadSignals;
use serde_json::Value;
use uuid::Uuid;

use enigma_core::{
    rbac::{SCOPE_ESO_READ, SCOPE_SECRETS_ADMIN, SCOPE_SECRETS_READ, SCOPE_SECRETS_WRITE},
    state::AppState,
};

use crate::features::api_keys::{
    models::{ApiKeyCreateForm, DeleteForm},
    views::{ApiKeyCreatedTemplate, ApiKeyRowView, ApiKeysTemplate},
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
            "/ui/projects/{project}/api-keys",
            axum::routing::get(api_keys_page).post(api_key_create_submit),
        )
        .route(
            "/ui/projects/{project}/api-keys/{key_id}/delete",
            axum::routing::post(api_key_delete_submit),
        )
}

async fn api_keys_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(project): Path<String>,
    Query(query): Query<ProjectQuery>,
    _signals: Option<ReadSignals<Value>>,
) -> impl IntoResponse {
    let (jar, csrf) = ensure_csrf_cookie(jar);
    let ctx = match load_page_context(&state.pool, &jar, Some(&project)).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };
    if let Some(response) = redirect_if_onboarding(&jar, &ctx) {
        return response;
    }

    let keys = match db::list_api_keys(&state.pool, ctx.user.id, &project).await {
        Ok(keys) => keys,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    let rows = keys
        .into_iter()
        .enumerate()
        .map(|(idx, key)| ApiKeyRowView {
            name: key.name,
            scopes: key.scopes.join(", "),
            created_at: key.created_at,
            expires_at: key.expires_at.unwrap_or_else(|| "—".to_string()),
            last_used_at: key.last_used_at.unwrap_or_else(|| "—".to_string()),
            delete_url: format!("/ui/projects/{}/api-keys/{}/delete", project, key.id),
            delay: idx * 60,
        })
        .collect::<Vec<_>>();

    let template = ApiKeysTemplate {
        base: layout::base_context(
            format!("API Keys · {project}"),
            Some(&ctx),
            query.notice.as_deref(),
            query.error.as_deref(),
            Some(ActiveNav::ApiKeys),
        ),
        csrf,
        create_url: format!("/ui/projects/{project}/api-keys"),
        rows,
        secrets_read: SCOPE_SECRETS_READ.to_string(),
        secrets_write: SCOPE_SECRETS_WRITE.to_string(),
        secrets_admin: SCOPE_SECRETS_ADMIN.to_string(),
        eso_read: SCOPE_ESO_READ.to_string(),
    };

    let body = match render_template(template) {
        Ok(body) => body,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    (jar, Html(body)).into_response()
}

async fn api_key_create_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(project): Path<String>,
    Form(payload): Form<ApiKeyCreateForm>,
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

    let result = db::create_api_key(&state.pool, ctx.user.id, &project, payload).await;
    match result {
        Ok(token) => {
            let template = ApiKeyCreatedTemplate {
                base: layout::base_context(
                    format!("API Key · {project}"),
                    Some(&ctx),
                    Some("Key generated"),
                    None,
                    Some(ActiveNav::ApiKeys),
                ),
                token,
                back_url: format!("/ui/projects/{project}/api-keys"),
            };

            match render_template(template) {
                Ok(body) => Html(body).into_response(),
                Err(err) => ui_error_response(err, Some(&ctx)),
            }
        }
        Err(err) => ui_error_response(err, Some(&ctx)),
    }
}

async fn api_key_delete_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((project, key_id)): Path<(String, Uuid)>,
    Form(payload): Form<DeleteForm>,
) -> impl IntoResponse {
    if let Err(err) = validate_csrf(&jar, &payload.csrf_token) {
        return ui_error_response(err, None);
    }

    let ctx = match load_page_context(&state.pool, &jar, Some(&project)).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_error_response(err, None),
    };
    if let Some(response) = redirect_if_onboarding(&jar, &ctx) {
        return response;
    }

    let result = db::delete_api_key(&state.pool, ctx.user.id, &project, key_id).await;
    match result {
        Ok(()) => Redirect::to(&format!(
            "/ui/projects/{}/api-keys?notice=Key%20revoked",
            project
        ))
        .into_response(),
        Err(err) => ui_error_response(err, Some(&ctx)),
    }
}
