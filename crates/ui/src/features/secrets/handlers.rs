use axum::{
    Form, Router,
    extract::{Path, Query, State},
    response::{Html, IntoResponse, Redirect},
};
use axum_extra::extract::CookieJar;

use enigma_core::{
    error::AppError,
    secrets::{self as core_secrets, SecretRest},
    state::AppState,
};

use crate::features::secrets::{
    models::{CreateSecretForm, SecretActionForm, SecretFilter, SecretPageQuery},
    views::{
        EnvOptionView, NewSecretTemplate, SecretDetailTemplate, SecretRowView,
        SecretVersionDetailTemplate, SecretVersionsTemplate, SecretsTemplate, VersionLinkView,
        VersionRowView,
    },
};
use crate::shared::{
    db,
    helpers::{
        ensure_csrf_cookie, load_page_context, redirect_if_onboarding, ui_error_response,
        ui_login_or_error, validate_csrf,
    },
    layout::{self, ActiveNav},
    views::render_template,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/ui/projects/{project}/envs/{env}/secrets",
            axum::routing::get(secrets_page).post(create_secret_submit),
        )
        .route(
            "/ui/projects/{project}/envs/{env}/secrets/new",
            axum::routing::get(new_secret_page),
        )
        .route(
            "/ui/projects/{project}/envs/{env}/secrets/{*rest}",
            axum::routing::get(secret_detail_page).post(secret_action_submit),
        )
}

async fn secrets_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((project, env)): Path<(String, String)>,
    Query(query): Query<SecretPageQuery>,
) -> impl IntoResponse {
    let (jar, _csrf) = ensure_csrf_cookie(jar);
    let ctx = match load_page_context(&state.pool, &jar, Some(&project)).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };
    if let Some(response) = redirect_if_onboarding(&jar, &ctx) {
        return response;
    }

    if !core_secrets::is_env_allowed(&env) {
        let err = AppError::unprocessable("invalid environment");
        return ui_error_response(err, Some(&ctx));
    }

    let filter = SecretFilter {
        path: query.path.clone(),
        key: query.key.clone(),
    };

    let rows = match db::list_secrets(&state.pool, ctx.user.id, &project, &env, &filter).await {
        Ok(rows) => rows,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    let rows = rows
        .into_iter()
        .enumerate()
        .map(|(idx, row)| SecretRowView {
            detail_url: format!(
                "/ui/projects/{}/envs/{}/secrets/{}/{}",
                project, env, row.path, row.key
            ),
            path: row.path,
            key: row.key,
            latest_version: row.latest_version,
            updated_at: row.updated_at,
            delay: idx * 60,
        })
        .collect::<Vec<_>>();

    let env_options = core_secrets::default_envs()
        .into_iter()
        .map(|name| EnvOptionView {
            url: format!("/ui/projects/{}/envs/{}/secrets", project, name),
            selected: name == env,
            name,
        })
        .collect::<Vec<_>>();

    let template = SecretsTemplate {
        base: layout::base_context(
            format!("Secrets · {project}"),
            Some(&ctx),
            query.notice.as_deref(),
            query.error.as_deref(),
            Some(ActiveNav::Secrets),
        ),
        new_secret_url: format!("/ui/projects/{project}/envs/{env}/secrets/new"),
        env_options,
        path_value: query.path.unwrap_or_default(),
        key_value: query.key.unwrap_or_default(),
        rows,
    };

    let body = match render_template(template) {
        Ok(body) => body,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    (jar, Html(body)).into_response()
}

async fn new_secret_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((project, env)): Path<(String, String)>,
    Query(query): Query<crate::shared::models::ProjectQuery>,
) -> impl IntoResponse {
    let (jar, csrf) = ensure_csrf_cookie(jar);
    let ctx = match load_page_context(&state.pool, &jar, Some(&project)).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };
    if let Some(response) = redirect_if_onboarding(&jar, &ctx) {
        return response;
    }

    if !core_secrets::is_env_allowed(&env) {
        let err = AppError::unprocessable("invalid environment");
        return ui_error_response(err, Some(&ctx));
    }

    let template = NewSecretTemplate {
        base: layout::base_context(
            format!("New secret · {project}"),
            Some(&ctx),
            query.notice.as_deref(),
            query.error.as_deref(),
            Some(ActiveNav::Secrets),
        ),
        csrf,
        create_url: format!("/ui/projects/{project}/envs/{env}/secrets"),
        back_url: format!("/ui/projects/{project}/envs/{env}/secrets"),
    };

    let body = match render_template(template) {
        Ok(body) => body,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    (jar, Html(body)).into_response()
}

async fn create_secret_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((project, env)): Path<(String, String)>,
    Form(payload): Form<CreateSecretForm>,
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

    let result = db::create_secret(&state, ctx.user.id, &project, &env, &payload).await;
    match result {
        Ok(()) => {
            let url = format!(
                "/ui/projects/{}/envs/{}/secrets/{}/{}?notice=Secret%20created",
                project, env, payload.path, payload.key
            );
            Redirect::to(&url).into_response()
        }
        Err(err) => ui_error_response(err, Some(&ctx)),
    }
}

async fn secret_detail_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((project, env, rest)): Path<(String, String, String)>,
    Query(query): Query<crate::shared::models::ProjectQuery>,
) -> impl IntoResponse {
    let (jar, csrf) = ensure_csrf_cookie(jar);
    let ctx = match load_page_context(&state.pool, &jar, Some(&project)).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };
    if let Some(response) = redirect_if_onboarding(&jar, &ctx) {
        return response;
    }

    if !core_secrets::is_env_allowed(&env) {
        let err = AppError::unprocessable("invalid environment");
        return ui_error_response(err, Some(&ctx));
    }

    let parsed = match core_secrets::parse_secret_rest(&rest) {
        Ok(parsed) => parsed,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    let body =
        match parsed {
            SecretRest::Secret { path, key } => {
                let detail =
                    match db::load_secret_latest(&state, ctx.user.id, &project, &env, &path, &key)
                        .await
                    {
                        Ok(detail) => detail,
                        Err(err) => return ui_error_response(err, Some(&ctx)),
                    };
                let versions =
                    match db::list_versions(&state.pool, ctx.user.id, &project, &env, &path, &key)
                        .await
                    {
                        Ok(versions) => versions,
                        Err(err) => return ui_error_response(err, Some(&ctx)),
                    };

                let versions = versions
                    .into_iter()
                    .map(|version| VersionLinkView {
                        url: format!(
                            "/ui/projects/{}/envs/{}/secrets/{}/{}/versions/{}",
                            project, env, path, key, version.version
                        ),
                        version: version.version,
                        created_at: version.created_at,
                    })
                    .collect::<Vec<_>>();

                let template = SecretDetailTemplate {
                    base: layout::base_context(
                        format!("Secret · {project}"),
                        Some(&ctx),
                        query.notice.as_deref(),
                        query.error.as_deref(),
                        Some(ActiveNav::Secrets),
                    ),
                    project: project.clone(),
                    env: env.clone(),
                    path: path.clone(),
                    key: key.clone(),
                    version: detail.version,
                    created_at: detail.created_at,
                    value: detail.value,
                    versions,
                    csrf: csrf.clone(),
                    back_url: format!("/ui/projects/{project}/envs/{env}/secrets"),
                    action_url: format!("/ui/projects/{project}/envs/{env}/secrets/{path}/{key}"),
                };

                match render_template(template) {
                    Ok(body) => body,
                    Err(err) => return ui_error_response(err, Some(&ctx)),
                }
            }
            SecretRest::Versions { path, key } => {
                let versions =
                    match db::list_versions(&state.pool, ctx.user.id, &project, &env, &path, &key)
                        .await
                    {
                        Ok(versions) => versions,
                        Err(err) => return ui_error_response(err, Some(&ctx)),
                    };
                let rows = versions
                    .into_iter()
                    .map(|version| VersionRowView {
                        url: format!(
                            "/ui/projects/{}/envs/{}/secrets/{}/{}/versions/{}",
                            project, env, path, key, version.version
                        ),
                        version: version.version,
                        created_at: version.created_at,
                        actor: version
                            .created_by
                            .map(|id| id.to_string())
                            .unwrap_or_else(|| "system".to_string()),
                    })
                    .collect::<Vec<_>>();

                let template = SecretVersionsTemplate {
                    base: layout::base_context(
                        format!("Secret · {project}"),
                        Some(&ctx),
                        query.notice.as_deref(),
                        query.error.as_deref(),
                        Some(ActiveNav::Secrets),
                    ),
                    project: project.clone(),
                    env: env.clone(),
                    path: path.clone(),
                    key: key.clone(),
                    back_url: format!("/ui/projects/{project}/envs/{env}/secrets/{path}/{key}"),
                    rows,
                };

                match render_template(template) {
                    Ok(body) => body,
                    Err(err) => return ui_error_response(err, Some(&ctx)),
                }
            }
            SecretRest::Version { path, key, version } => {
                let detail = match db::load_secret_version(
                    &state,
                    ctx.user.id,
                    &project,
                    &env,
                    &path,
                    &key,
                    version,
                )
                .await
                {
                    Ok(detail) => detail,
                    Err(err) => return ui_error_response(err, Some(&ctx)),
                };

                let template = SecretVersionDetailTemplate {
                    base: layout::base_context(
                        format!("Secret · {project}"),
                        Some(&ctx),
                        query.notice.as_deref(),
                        query.error.as_deref(),
                        Some(ActiveNav::Secrets),
                    ),
                    project: project.clone(),
                    env: env.clone(),
                    path: path.clone(),
                    key: key.clone(),
                    version,
                    created_at: detail.created_at,
                    value: detail.value,
                    back_url: format!("/ui/projects/{project}/envs/{env}/secrets/{path}/{key}"),
                };

                match render_template(template) {
                    Ok(body) => body,
                    Err(err) => return ui_error_response(err, Some(&ctx)),
                }
            }
        };

    (jar, Html(body)).into_response()
}

async fn secret_action_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((project, env, rest)): Path<(String, String, String)>,
    Form(payload): Form<SecretActionForm>,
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

    let parsed = match core_secrets::parse_secret_rest(&rest) {
        Ok(parsed) => parsed,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    let SecretRest::Secret { path, key } = parsed else {
        return ui_error_response(AppError::bad_request("invalid secret path"), Some(&ctx));
    };

    let result = match payload.action.as_str() {
        "update" => {
            db::update_secret(
                &state,
                ctx.user.id,
                &project,
                &env,
                &path,
                &key,
                payload.value,
            )
            .await
        }
        "delete" => db::delete_secret(&state, ctx.user.id, &project, &env, &path, &key).await,
        _ => Err(AppError::bad_request("invalid action")),
    };

    match result {
        Ok(()) => {
            let notice = if payload.action == "delete" {
                "Secret%20deleted"
            } else {
                "Secret%20updated"
            };
            let target = if payload.action == "delete" {
                format!(
                    "/ui/projects/{}/envs/{}/secrets?notice={notice}",
                    project,
                    env,
                    notice = notice,
                )
            } else {
                format!(
                    "/ui/projects/{}/envs/{}/secrets/{}/{}?notice={notice}",
                    project,
                    env,
                    path,
                    key,
                    notice = notice,
                )
            };
            Redirect::to(&target).into_response()
        }
        Err(err) => ui_error_response(err, Some(&ctx)),
    }
}
