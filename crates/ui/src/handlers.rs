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
    auth, error::AppError,
    rbac::{SCOPE_ESO_READ, SCOPE_SECRETS_ADMIN, SCOPE_SECRETS_READ, SCOPE_SECRETS_WRITE},
    secrets::{self as core_secrets, SecretRest},
    state::AppState,
};

use crate::{
    db,
    helpers::{
        enforce_password_change, ensure_csrf_cookie, load_page_context, session_user_id,
        ui_error_response, ui_login_or_error, validate_csrf,
    },
    models::{
        AdminMemberAddForm, AdminProjectCreateForm, AdminUserCreateForm, ApiKeyCreateForm,
        CreateSecretForm, DeleteForm, LoginForm, MemberAddForm, MemberRoleForm, PasswordChangeForm,
        ProjectQuery, SecretActionForm, SecretFilter, SecretPageQuery,
    },
    views::{
        self, ActiveNav, AdminTemplate, ApiKeyCreatedTemplate, ApiKeysTemplate, LoginTemplate,
        MembersTemplate, NewSecretTemplate, OnboardingTemplate, ProjectsTemplate,
        SecretDetailTemplate, SecretVersionDetailTemplate, SecretVersionsTemplate, SecretsTemplate,
    },
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", axum::routing::get(index))
        .route(
            "/ui/login",
            axum::routing::get(login_page).post(login_submit),
        )
        .route("/ui/logout", axum::routing::post(logout_submit))
        .route(
            "/ui/onboarding",
            axum::routing::get(onboarding_page).post(onboarding_submit),
        )
        .route("/ui/projects", axum::routing::get(projects_page))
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
        .route(
            "/ui/projects/{project}/api-keys",
            axum::routing::get(api_keys_page).post(api_key_create_submit),
        )
        .route(
            "/ui/projects/{project}/api-keys/{key_id}/delete",
            axum::routing::post(api_key_delete_submit),
        )
        .route("/ui/admin", axum::routing::get(admin_page))
        .route("/ui/admin/users", axum::routing::post(admin_user_create_submit))
        .route("/ui/admin/projects", axum::routing::post(admin_project_create_submit))
        .route("/ui/admin/members", axum::routing::post(admin_member_add_submit))
}

fn redirect_if_onboarding(
    jar: &CookieJar,
    ctx: &crate::models::PageContext,
) -> Option<axum::response::Response> {
    enforce_password_change(ctx).map(|redirect| (jar.clone(), redirect).into_response())
}

async fn index(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    match session_user_id(&state.pool, &jar).await {
        Ok(Some(_)) => Redirect::to("/ui/projects").into_response(),
        Ok(None) => Redirect::to("/ui/login").into_response(),
        Err(err) => ui_error_response(err, None),
    }
}

async fn login_page(jar: CookieJar, Query(query): Query<ProjectQuery>) -> impl IntoResponse {
    let (jar, csrf) = ensure_csrf_cookie(jar);

    let template = LoginTemplate {
        base: views::base_context(
            "Login",
            None,
            query.notice.as_deref(),
            query.error.as_deref(),
            None,
        ),
        csrf,
    };

    let body = match views::render_template(template) {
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

    let user_id =
        match auth::authenticate_user(&state.pool, &payload.email, &payload.password).await {
            Ok(user_id) => user_id,
            Err(_) => {
                let redirect = "/ui/login?error=Invalid%20credentials";
                return Redirect::to(redirect).into_response();
            }
        };

    let cookie = match auth::issue_session_cookie(&state.pool, user_id).await {
        Ok(cookie) => cookie,
        Err(err) => return ui_error_response(err, None),
    };

    let jar = jar.add(cookie);
    let user = match db::load_user(&state.pool, user_id).await {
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

async fn projects_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<ProjectQuery>,
) -> impl IntoResponse {
    let (jar, _csrf) = ensure_csrf_cookie(jar);
    let ctx = match load_page_context(&state.pool, &jar, None).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };
    if let Some(response) = redirect_if_onboarding(&jar, &ctx) {
        return response;
    }

    let default_env = views::default_env();
    let projects = ctx
        .projects
        .iter()
        .enumerate()
        .map(|(idx, project)| views::ProjectCardView {
            url: format!(
                "/ui/projects/{}/envs/{}/secrets",
                project.slug, default_env
            ),
            name: project.name.clone(),
            slug: project.slug.clone(),
            role: project.role.as_str().to_string(),
            delay: idx * 80,
        })
        .collect::<Vec<_>>();

    let template = ProjectsTemplate {
        base: views::base_context(
            "Projects",
            Some(&ctx),
            query.notice.as_deref(),
            query.error.as_deref(),
            None,
        ),
        projects,
    };

    let body = match views::render_template(template) {
        Ok(body) => body,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    (jar, Html(body)).into_response()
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
        .map(|(idx, row)| views::SecretRowView {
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
        .map(|name| views::EnvOptionView {
            url: format!("/ui/projects/{}/envs/{}/secrets", project, name),
            selected: name == env,
            name,
        })
        .collect::<Vec<_>>();

    let template = SecretsTemplate {
        base: views::base_context(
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

    let body = match views::render_template(template) {
        Ok(body) => body,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    (jar, Html(body)).into_response()
}

async fn new_secret_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((project, env)): Path<(String, String)>,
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

    if !core_secrets::is_env_allowed(&env) {
        let err = AppError::unprocessable("invalid environment");
        return ui_error_response(err, Some(&ctx));
    }

    let template = NewSecretTemplate {
        base: views::base_context(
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

    let body = match views::render_template(template) {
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

    if !core_secrets::is_env_allowed(&env) {
        let err = AppError::unprocessable("invalid environment");
        return ui_error_response(err, Some(&ctx));
    }

    let parsed = match core_secrets::parse_secret_rest(&rest) {
        Ok(parsed) => parsed,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    let body = match parsed {
        SecretRest::Secret { path, key } => {
            let detail = match db::load_secret_latest(&state, ctx.user.id, &project, &env, &path, &key).await {
                Ok(detail) => detail,
                Err(err) => return ui_error_response(err, Some(&ctx)),
            };
            let versions = match db::list_versions(&state.pool, ctx.user.id, &project, &env, &path, &key).await {
                Ok(versions) => versions,
                Err(err) => return ui_error_response(err, Some(&ctx)),
            };

            let versions = versions
                .into_iter()
                .map(|version| views::VersionLinkView {
                    url: format!(
                        "/ui/projects/{}/envs/{}/secrets/{}/{}/versions/{}",
                        project, env, path, key, version.version
                    ),
                    version: version.version,
                    created_at: version.created_at,
                })
                .collect::<Vec<_>>();

            let template = SecretDetailTemplate {
                base: views::base_context(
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

            match views::render_template(template) {
                Ok(body) => body,
                Err(err) => return ui_error_response(err, Some(&ctx)),
            }
        }
        SecretRest::Versions { path, key } => {
            let versions = match db::list_versions(&state.pool, ctx.user.id, &project, &env, &path, &key).await {
                Ok(versions) => versions,
                Err(err) => return ui_error_response(err, Some(&ctx)),
            };
            let rows = versions
                .into_iter()
                .map(|version| views::VersionRowView {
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
                base: views::base_context(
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

            match views::render_template(template) {
                Ok(body) => body,
                Err(err) => return ui_error_response(err, Some(&ctx)),
            }
        }
        SecretRest::Version { path, key, version } => {
            let detail = match db::load_secret_version(&state, ctx.user.id, &project, &env, &path, &key, version).await {
                Ok(detail) => detail,
                Err(err) => return ui_error_response(err, Some(&ctx)),
            };

            let template = SecretVersionDetailTemplate {
                base: views::base_context(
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

            match views::render_template(template) {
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
                    project, env, notice = notice,
                )
            } else {
                format!(
                    "/ui/projects/{}/envs/{}/secrets/{}/{}?notice={notice}",
                    project, env, path, key, notice = notice,
                )
            };
            Redirect::to(&target).into_response()
        }
        Err(err) => ui_error_response(err, Some(&ctx)),
    }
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
        .map(|(idx, member)| views::MemberRowView {
            email: member.email,
            update_url: format!("/ui/projects/{}/members/{}", project, member.user_id),
            remove_url: format!("/ui/projects/{}/members/{}/remove", project, member.user_id),
            role_options: views::role_options(Some(member.role)),
            delay: idx * 60,
        })
        .collect::<Vec<_>>();

    let template = MembersTemplate {
        base: views::base_context(
            format!("Members · {project}"),
            Some(&ctx),
            query.notice.as_deref(),
            query.error.as_deref(),
            Some(ActiveNav::Members),
        ),
        csrf,
        add_url: format!("/ui/projects/{project}/members"),
        add_role_options: views::role_options(None),
        rows,
    };

    let body = match views::render_template(template) {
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
        .map(|(idx, key)| views::ApiKeyRowView {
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
        base: views::base_context(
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

    let body = match views::render_template(template) {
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
                base: views::base_context(
                    format!("API Key · {project}"),
                    Some(&ctx),
                    Some("Key generated"),
                    None,
                    Some(ActiveNav::ApiKeys),
                ),
                token,
                back_url: format!("/ui/projects/{project}/api-keys"),
            };

            match views::render_template(template) {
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
        base: views::base_context(
            "Set password",
            Some(&ctx),
            query.notice.as_deref(),
            query.error.as_deref(),
            None,
        ),
        csrf,
    };

    let body = match views::render_template(template) {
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
            .map(|(_, email)| views::AdminUserOptionView { email })
            .collect(),
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };
    let projects = match db::list_all_projects(&state.pool).await {
        Ok(projects) => projects
            .into_iter()
            .map(|(slug, name)| views::AdminProjectOptionView { slug, name })
            .collect(),
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    let template = AdminTemplate {
        base: views::base_context(
            "Admin",
            Some(&ctx),
            query.notice.as_deref(),
            query.error.as_deref(),
            Some(ActiveNav::Admin),
        ),
        csrf,
        users,
        projects,
        role_options: views::role_options(None),
    };

    let body = match views::render_template(template) {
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

    match db::admin_add_member(
        &state.pool,
        &payload.project,
        &payload.email,
        &payload.role,
    )
    .await
    {
        Ok(()) => Redirect::to("/ui/admin?notice=Member%20assigned").into_response(),
        Err(err) => ui_error_response(err, Some(&ctx)),
    }
}
