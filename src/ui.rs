use std::{collections::HashSet, str::FromStr};

use axum::{
    Form, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect},
};
use axum_extra::extract::CookieJar;
use base64::Engine;
use rand::RngCore;
use serde::Deserialize;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{
    app::AppState,
    auth::{self, SESSION_COOKIE},
    crypto::{self, SecretAad},
    error::AppError,
    rbac::{Role, SCOPE_ESO_READ, SCOPE_SECRETS_ADMIN, SCOPE_SECRETS_READ, SCOPE_SECRETS_WRITE},
};

const CSRF_COOKIE: &str = "csrf";
const DATE_FORMAT: &str = "YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"";
const ALGO_NAME: &str = "chacha20poly1305";

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    email: String,
    password: String,
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct ProjectQuery {
    notice: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SecretFilter {
    path: Option<String>,
    key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SecretPageQuery {
    path: Option<String>,
    key: Option<String>,
    notice: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateSecretForm {
    path: String,
    key: String,
    value: String,
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct SecretActionForm {
    action: String,
    value: Option<String>,
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct MemberAddForm {
    email: String,
    role: String,
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct MemberRoleForm {
    role: String,
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct ApiKeyCreateForm {
    name: String,
    scopes: Option<Vec<String>>,
    expires_at: Option<String>,
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct DeleteForm {
    csrf_token: String,
}

#[derive(Debug)]
struct UserContext {
    id: Uuid,
    email: String,
}

#[derive(Clone, Debug)]
struct ProjectSummary {
    slug: String,
    name: String,
    role: Role,
}

#[derive(Debug)]
struct SecretListRow {
    path: String,
    key: String,
    latest_version: i32,
    updated_at: String,
}

#[derive(Debug)]
struct SecretDetail {
    value: String,
    version: i32,
    created_at: String,
}

#[derive(Debug)]
struct SecretVersionRow {
    version: i32,
    created_at: String,
    created_by: Option<Uuid>,
}

#[derive(Debug)]
struct MemberRow {
    user_id: Uuid,
    email: String,
    role: Role,
}

#[derive(Debug)]
struct ApiKeyRow {
    id: Uuid,
    name: String,
    scopes: Vec<String>,
    created_at: String,
    expires_at: Option<String>,
    last_used_at: Option<String>,
}

#[derive(Debug)]
struct PageContext {
    user: UserContext,
    projects: Vec<ProjectSummary>,
    active_project: Option<ProjectSummary>,
}

#[derive(Debug)]
enum SecretRest {
    Secret { path: String, key: String },
    Versions { path: String, key: String },
    Version { path: String, key: String, version: i32 },
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", axum::routing::get(index))
        .route("/ui/login", axum::routing::get(login_page).post(login_submit))
        .route("/ui/logout", axum::routing::post(logout_submit))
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
    let notice = query.notice.as_deref();
    let error = query.error.as_deref();

    let body = format!(
        r#"<section class="auth-card">
            <div class="auth-header">
                <p class="eyebrow">Enigma Secret Server</p>
                <h1>Sign in</h1>
                <p class="subtle">Manage secrets across environments with Datastar-enhanced workflows.</p>
            </div>
            <form method="post" action="/ui/login" class="form-grid">
                <input type="hidden" name="csrf_token" value="{csrf}">
                <label>
                    <span>Email</span>
                    <input name="email" type="email" placeholder="you@company.com" required>
                </label>
                <label>
                    <span>Password</span>
                    <input name="password" type="password" placeholder="••••••••" required>
                </label>
                <button class="btn primary" type="submit">Continue</button>
            </form>
        </section>"#
    );

    let content = render_page(
        "Login",
        None,
        &body,
        notice,
        error,
    );
    (jar, Html(content)).into_response()
}

async fn login_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(payload): Form<LoginForm>,
) -> impl IntoResponse {
    if let Err(err) = validate_csrf(&jar, &payload.csrf_token) {
        return ui_error_response(err, None);
    }

    let user_id = match auth::authenticate_user(&state.pool, &payload.email, &payload.password).await {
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
    (jar, Redirect::to("/ui/projects")).into_response()
}

async fn logout_submit(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    let Some(cookie) = jar.get(SESSION_COOKIE) else {
        return (jar, Redirect::to("/ui/login")).into_response();
    };

    if let Ok(session_id) = Uuid::parse_str(cookie.value()) {
        let _ = sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1")
            .bind(session_id)
            .execute(&state.pool)
            .await;
    }

    let jar = jar.remove(cookie::Cookie::from(SESSION_COOKIE));
    (jar, Redirect::to("/ui/login?notice=Signed%20out")).into_response()
}

async fn projects_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<ProjectQuery>,
) -> impl IntoResponse {
    let (jar, csrf) = ensure_csrf_cookie(jar);
    let ctx = match load_page_context(&state.pool, &jar, None).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };

    let mut cards = String::new();
    for (idx, project) in ctx.projects.iter().enumerate() {
        let env = default_envs().get(0).cloned().unwrap_or_else(|| "dev".to_string());
        let url = format!(
            "/ui/projects/{}/envs/{}/secrets",
            escape_html(&project.slug),
            escape_html(&env)
        );
        cards.push_str(&format!(
            r#"<a class="project-card" href="{url}" style="animation-delay: {delay}ms;">
                <div>
                    <h3>{name}</h3>
                    <p>{slug}</p>
                </div>
                <span class="pill">{role}</span>
            </a>"#,
            url = url,
            delay = idx * 80,
            name = escape_html(&project.name),
            slug = escape_html(&project.slug),
            role = project.role.as_str(),
        ));
    }

    let body = format!(
        r#"<section class="section">
            <div class="section-header">
                <div>
                    <h1>Your projects</h1>
                    <p class="subtle">Switch contexts quickly. Each project maps to an isolated namespace.</p>
                </div>
            </div>
            <div class="project-grid">{cards}</div>
            <div class="hint">Need access? Ask a project owner to add your account.</div>
        </section>"#,
    );

    let content = render_page("Projects", Some((&ctx, &csrf)), &body, query.notice.as_deref(), query.error.as_deref());
    (jar, Html(content)).into_response()
}

async fn secrets_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((project, env)): Path<(String, String)>,
    Query(query): Query<SecretPageQuery>,
) -> impl IntoResponse {
    let (jar, csrf) = ensure_csrf_cookie(jar);
    let ctx = match load_page_context(&state.pool, &jar, Some(&project)).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };

    if !is_env_allowed(&env) {
        let err = AppError::unprocessable("invalid environment");
        return ui_error_response(err, Some(&ctx));
    }

    let filter = SecretFilter {
        path: query.path.clone(),
        key: query.key.clone(),
    };

    let rows = match list_secrets(&state.pool, ctx.user.id, &project, &env, &filter).await {
        Ok(rows) => rows,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    let mut table_rows = String::new();
    for (idx, row) in rows.iter().enumerate() {
        let detail_url = format!(
            "/ui/projects/{}/envs/{}/secrets/{}/{}",
            escape_html(&project),
            escape_html(&env),
            escape_html(&row.path),
            escape_html(&row.key)
        );
        table_rows.push_str(&format!(
            r#"<tr style="animation-delay: {delay}ms;">
                <td><a href="{detail_url}">{path}</a></td>
                <td>{key}</td>
                <td>v{version}</td>
                <td class="muted">{updated}</td>
                <td class="actions">
                    <a class="link" href="{detail_url}">View</a>
                </td>
            </tr>"#,
            delay = idx * 60,
            detail_url = detail_url,
            path = escape_html(&row.path),
            key = escape_html(&row.key),
            version = row.latest_version,
            updated = escape_html(&row.updated_at),
        ));
    }

    let envs = env_selector(&project, &env);
    let path_value = query.path.clone().unwrap_or_default();
    let key_value = query.key.clone().unwrap_or_default();

    let body = format!(
        r#"<section class="section">
            <div class="section-header">
                <div>
                    <h1>Secret browser</h1>
                    <p class="subtle">Browse metadata only. Values appear in the detail view.</p>
                </div>
                <a class="btn primary" href="/ui/projects/{project}/envs/{env}/secrets/new">New secret</a>
            </div>
            <div class="panel">
                <form class="filter-bar" method="get">
                    {envs}
                    <label>
                        <span>Path</span>
                        <input name="path" value="{path_value}" placeholder="apps/payment">
                    </label>
                    <label>
                        <span>Key</span>
                        <input name="key" value="{key_value}" placeholder="DATABASE_URL">
                    </label>
                    <button class="btn" type="submit">Filter</button>
                </form>
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Path</th>
                                <th>Key</th>
                                <th>Version</th>
                                <th>Updated</th>
                                <th></th>
                            </tr>
                        </thead>
                        <tbody>
                            {table_rows}
                        </tbody>
                    </table>
                </div>
            </div>
        </section>"#,
        project = escape_html(&project),
        env = escape_html(&env),
        envs = envs,
        path_value = escape_html(&path_value),
        key_value = escape_html(&key_value),
        table_rows = table_rows,
    );

    let content = render_page(
        &format!("Secrets · {project}"),
        Some((&ctx, &csrf)),
        &body,
        query.notice.as_deref(),
        query.error.as_deref(),
    );
    (jar, Html(content)).into_response()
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

    if !is_env_allowed(&env) {
        let err = AppError::unprocessable("invalid environment");
        return ui_error_response(err, Some(&ctx));
    }

    let body = format!(
        r#"<section class="section">
            <div class="section-header">
                <div>
                    <h1>Create secret</h1>
                    <p class="subtle">Write the secret once, then rotate via updates.</p>
                </div>
                <a class="btn" href="/ui/projects/{project}/envs/{env}/secrets">Back to list</a>
            </div>
            <div class="panel">
                <form method="post" action="/ui/projects/{project}/envs/{env}/secrets" class="form-grid">
                    <input type="hidden" name="csrf_token" value="{csrf}">
                    <label>
                        <span>Path</span>
                        <input name="path" placeholder="apps/payment" required>
                    </label>
                    <label>
                        <span>Key</span>
                        <input name="key" placeholder="DATABASE_URL" required>
                    </label>
                    <label>
                        <span>Value</span>
                        <textarea name="value" rows="5" placeholder="Secret value" required></textarea>
                    </label>
                    <button class="btn primary" type="submit">Create secret</button>
                </form>
            </div>
        </section>"#,
        project = escape_html(&project),
        env = escape_html(&env),
        csrf = csrf,
    );

    let content = render_page(
        &format!("New secret · {project}"),
        Some((&ctx, &csrf)),
        &body,
        query.notice.as_deref(),
        query.error.as_deref(),
    );
    (jar, Html(content)).into_response()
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

    let result = create_secret(&state, ctx.user.id, &project, &env, &payload).await;
    match result {
        Ok(()) => {
            let url = format!(
                "/ui/projects/{}/envs/{}/secrets/{}/{}?notice=Secret%20created",
                escape_html(&project),
                escape_html(&env),
                escape_html(&payload.path),
                escape_html(&payload.key)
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

    if !is_env_allowed(&env) {
        let err = AppError::unprocessable("invalid environment");
        return ui_error_response(err, Some(&ctx));
    }

    let parsed = match parse_secret_rest(&rest) {
        Ok(parsed) => parsed,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    let body = match parsed {
        SecretRest::Secret { path, key } => {
            match render_secret_detail(&state, &ctx, &project, &env, &path, &key, &csrf) .await {
                Ok(body) => body,
                Err(err) => return ui_error_response(err, Some(&ctx)),
            }
        }
        SecretRest::Versions { path, key } => {
            match render_secret_versions(&state, &ctx, &project, &env, &path, &key) .await {
                Ok(body) => body,
                Err(err) => return ui_error_response(err, Some(&ctx)),
            }
        }
        SecretRest::Version { path, key, version } => {
            match render_secret_version_detail(&state, &ctx, &project, &env, &path, &key, version) .await {
                Ok(body) => body,
                Err(err) => return ui_error_response(err, Some(&ctx)),
            }
        }
    };

    let content = render_page(
        &format!("Secret · {project}"),
        Some((&ctx, &csrf)),
        &body,
        query.notice.as_deref(),
        query.error.as_deref(),
    );
    (jar, Html(content)).into_response()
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

    let parsed = match parse_secret_rest(&rest) {
        Ok(parsed) => parsed,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    let SecretRest::Secret { path, key } = parsed else {
        return ui_error_response(AppError::bad_request("invalid secret path"), Some(&ctx));
    };

    let result = match payload.action.as_str() {
        "update" => update_secret(
            &state,
            ctx.user.id,
            &project,
            &env,
            &path,
            &key,
            payload.value,
        )
        .await,
        "delete" => delete_secret(&state, ctx.user.id, &project, &env, &path, &key).await,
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
                    escape_html(&project),
                    escape_html(&env),
                    notice = notice,
                )
            } else {
                format!(
                    "/ui/projects/{}/envs/{}/secrets/{}/{}?notice={notice}",
                    escape_html(&project),
                    escape_html(&env),
                    escape_html(&path),
                    escape_html(&key),
                    notice = notice,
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

    let members = match list_members(&state.pool, ctx.user.id, &project).await {
        Ok(members) => members,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    let mut rows = String::new();
    for (idx, member) in members.iter().enumerate() {
        rows.push_str(&format!(
            r#"<tr style="animation-delay: {delay}ms;">
                <td>{email}</td>
                <td>
                    <form method="post" action="/ui/projects/{project}/members/{user_id}" class="inline">
                        <input type="hidden" name="csrf_token" value="{csrf}">
                        <select name="role">
                            {options}
                        </select>
                        <button class="btn tiny" type="submit">Update</button>
                    </form>
                </td>
                <td>
                    <form method="post" action="/ui/projects/{project}/members/{user_id}/remove">
                        <input type="hidden" name="csrf_token" value="{csrf}">
                        <button class="btn ghost tiny" type="submit">Remove</button>
                    </form>
                </td>
            </tr>"#,
            delay = idx * 60,
            email = escape_html(&member.email),
            project = escape_html(&project),
            user_id = member.user_id,
            csrf = csrf,
            options = role_options(member.role),
        ));
    }

    let body = format!(
        r#"<section class="section">
            <div class="section-header">
                <div>
                    <h1>Members</h1>
                    <p class="subtle">Project roles define what each member can do.</p>
                </div>
            </div>
            <div class="panel split">
                <div>
                    <h3>Invite member</h3>
                    <form method="post" action="/ui/projects/{project}/members" class="form-grid">
                        <input type="hidden" name="csrf_token" value="{csrf}">
                        <label>
                            <span>Email</span>
                            <input name="email" type="email" placeholder="member@company.com" required>
                        </label>
                        <label>
                            <span>Role</span>
                            <select name="role">{role_options}</select>
                        </label>
                        <button class="btn primary" type="submit">Add member</button>
                    </form>
                </div>
                <div>
                    <h3>Current members</h3>
                    <div class="table-wrap">
                        <table>
                            <thead>
                                <tr>
                                    <th>Email</th>
                                    <th>Role</th>
                                    <th></th>
                                </tr>
                            </thead>
                            <tbody>
                                {rows}
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </section>"#,
        project = escape_html(&project),
        csrf = csrf,
        role_options = role_select_options(None),
        rows = rows,
    );

    let content = render_page(
        &format!("Members · {project}"),
        Some((&ctx, &csrf)),
        &body,
        query.notice.as_deref(),
        query.error.as_deref(),
    );
    (jar, Html(content)).into_response()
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

    let result = add_member(&state.pool, ctx.user.id, &project, &payload.email, &payload.role).await;
    match result {
        Ok(()) => Redirect::to(&format!(
            "/ui/projects/{}/members?notice=Member%20added",
            escape_html(&project)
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

    let result = update_member_role(&state.pool, ctx.user.id, &project, user_id, &payload.role).await;
    match result {
        Ok(()) => Redirect::to(&format!(
            "/ui/projects/{}/members?notice=Member%20updated",
            escape_html(&project)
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

    let result = remove_member(&state.pool, ctx.user.id, &project, user_id).await;
    match result {
        Ok(()) => Redirect::to(&format!(
            "/ui/projects/{}/members?notice=Member%20removed",
            escape_html(&project)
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
) -> impl IntoResponse {
    let (jar, csrf) = ensure_csrf_cookie(jar);
    let ctx = match load_page_context(&state.pool, &jar, Some(&project)).await {
        Ok(ctx) => ctx,
        Err(err) => return ui_login_or_error(err, None),
    };

    let keys = match list_api_keys(&state.pool, ctx.user.id, &project).await {
        Ok(keys) => keys,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    let mut rows = String::new();
    for (idx, key) in keys.iter().enumerate() {
        rows.push_str(&format!(
            r#"<tr style="animation-delay: {delay}ms;">
                <td>{name}</td>
                <td>{scopes}</td>
                <td class="muted">{created}</td>
                <td class="muted">{expires}</td>
                <td class="muted">{last_used}</td>
                <td>
                    <form method="post" action="/ui/projects/{project}/api-keys/{key_id}/delete">
                        <input type="hidden" name="csrf_token" value="{csrf}">
                        <button class="btn ghost tiny" type="submit">Revoke</button>
                    </form>
                </td>
            </tr>"#,
            delay = idx * 60,
            name = escape_html(&key.name),
            scopes = escape_html(&key.scopes.join(", ")),
            created = escape_html(&key.created_at),
            expires = key.expires_at.as_deref().map(escape_html).unwrap_or_else(|| "—".into()),
            last_used = key.last_used_at.as_deref().map(escape_html).unwrap_or_else(|| "—".into()),
            project = escape_html(&project),
            key_id = key.id,
            csrf = csrf,
        ));
    }

    let body = format!(
        r#"<section class="section">
            <div class="section-header">
                <div>
                    <h1>API keys</h1>
                    <p class="subtle">Tokens for automation, ESO fetch, and CI workflows.</p>
                </div>
            </div>
            <div class="panel split">
                <div>
                    <h3>Create new key</h3>
                    <form method="post" action="/ui/projects/{project}/api-keys" class="form-grid">
                        <input type="hidden" name="csrf_token" value="{csrf}">
                        <label>
                            <span>Name</span>
                            <input name="name" placeholder="Deploy pipeline" required>
                        </label>
                        <label>
                            <span>Expires at (UTC)</span>
                            <input name="expires_at" type="datetime-local">
                        </label>
                        <fieldset>
                            <legend>Scopes</legend>
                            <label><input type="checkbox" name="scopes" value="{secrets_read}"> secrets:read</label>
                            <label><input type="checkbox" name="scopes" value="{secrets_write}"> secrets:write</label>
                            <label><input type="checkbox" name="scopes" value="{secrets_admin}"> secrets:admin</label>
                            <label><input type="checkbox" name="scopes" value="{eso_read}"> eso:read</label>
                        </fieldset>
                        <button class="btn primary" type="submit">Generate token</button>
                    </form>
                </div>
                <div>
                    <h3>Existing keys</h3>
                    <div class="table-wrap">
                        <table>
                            <thead>
                                <tr>
                                    <th>Name</th>
                                    <th>Scopes</th>
                                    <th>Created</th>
                                    <th>Expires</th>
                                    <th>Last used</th>
                                    <th></th>
                                </tr>
                            </thead>
                            <tbody>
                                {rows}
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </section>"#,
        project = escape_html(&project),
        csrf = csrf,
        rows = rows,
        secrets_read = SCOPE_SECRETS_READ,
        secrets_write = SCOPE_SECRETS_WRITE,
        secrets_admin = SCOPE_SECRETS_ADMIN,
        eso_read = SCOPE_ESO_READ,
    );

    let content = render_page(
        &format!("API Keys · {project}"),
        Some((&ctx, &csrf)),
        &body,
        query.notice.as_deref(),
        query.error.as_deref(),
    );
    (jar, Html(content)).into_response()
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

    let result = create_api_key(&state.pool, ctx.user.id, &project, payload).await;
    match result {
        Ok(token) => {
            let body = format!(
                r#"<section class="section">
                    <div class="section-header">
                        <div>
                            <h1>API key created</h1>
                            <p class="subtle">Copy the token now. You will not see it again.</p>
                        </div>
                        <a class="btn" href="/ui/projects/{project}/api-keys">Back to keys</a>
                    </div>
                    <div class="panel">
                        <div class="token-box" data-token>
                            <code>{token}</code>
                            <button class="btn tiny" type="button" data-copy-token>Copy</button>
                        </div>
                    </div>
                </section>"#,
                project = escape_html(&project),
                token = escape_html(&token),
            );

            let content = render_page(
                &format!("API Key · {project}"),
                Some((&ctx, "")),
                &body,
                Some("Key generated"),
                None,
            );
            Html(content).into_response()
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

    let result = delete_api_key(&state.pool, ctx.user.id, &project, key_id).await;
    match result {
        Ok(()) => Redirect::to(&format!(
            "/ui/projects/{}/api-keys?notice=Key%20revoked",
            escape_html(&project)
        ))
        .into_response(),
        Err(err) => ui_error_response(err, Some(&ctx)),
    }
}

fn ensure_csrf_cookie(jar: CookieJar) -> (CookieJar, String) {
    if let Some(value) = jar.get(CSRF_COOKIE).map(|cookie| cookie.value().to_string()) {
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

fn validate_csrf(jar: &CookieJar, token: &str) -> Result<(), AppError> {
    let Some(cookie) = jar.get(CSRF_COOKIE) else {
        return Err(AppError::unauthorized("missing csrf cookie"));
    };
    if cookie.value() != token {
        return Err(AppError::forbidden("invalid csrf token"));
    }
    Ok(())
}

async fn session_user_id(pool: &PgPool, jar: &CookieJar) -> Result<Option<Uuid>, AppError> {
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

async fn load_page_context(
    pool: &PgPool,
    jar: &CookieJar,
    active_project: Option<&str>,
) -> Result<PageContext, AppError> {
    let Some(user_id) = session_user_id(pool, jar).await? else {
        return Err(AppError::unauthorized("missing session"));
    };

    let user = load_user(pool, user_id).await?;
    let projects = list_projects(pool, user_id).await?;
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

async fn load_user(pool: &PgPool, user_id: Uuid) -> Result<UserContext, AppError> {
    let row = sqlx::query("SELECT email FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .map_err(|_| AppError::internal("failed to load user"))?;

    let row = row.ok_or_else(|| AppError::unauthorized("user not found"))?;
    let email: String = row
        .try_get("email")
        .map_err(|_| AppError::internal("failed to read email"))?;

    Ok(UserContext { id: user_id, email })
}

async fn list_projects(pool: &PgPool, user_id: Uuid) -> Result<Vec<ProjectSummary>, AppError> {
    let rows = sqlx::query(
        "SELECT p.slug, p.name, pm.role FROM projects p \
         JOIN project_members pm ON pm.project_id = p.id \
         WHERE pm.user_id = $1 ORDER BY p.name",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(|_| AppError::internal("failed to load projects"))?;

    rows.into_iter()
        .map(|row| {
            let role_str: String = row
                .try_get("role")
                .map_err(|_| AppError::internal("failed to read role"))?;
            let role = Role::from_str(&role_str).map_err(|_| AppError::internal("invalid role"))?;
            Ok(ProjectSummary {
                slug: row.get("slug"),
                name: row.get("name"),
                role,
            })
        })
        .collect()
}

fn default_envs() -> Vec<String> {
    let raw = std::env::var("ENVIRONMENTS").unwrap_or_else(|_| "dev,staging,prod".to_string());
    raw.split(',')
        .map(|entry| entry.trim().to_string())
        .filter(|entry| !entry.is_empty())
        .collect()
}

fn is_env_allowed(env: &str) -> bool {
    default_envs().iter().any(|entry| entry == env)
}

fn env_selector(project: &str, active_env: &str) -> String {
    let mut options = String::new();
    for env in default_envs() {
        let selected = if env == active_env { "selected" } else { "" };
        let url = format!(
            "/ui/projects/{}/envs/{}/secrets",
            escape_html(project),
            escape_html(&env)
        );
        options.push_str(&format!(
            r#"<option value="{url}" {selected}>{env}</option>"#,
            url = url,
            selected = selected,
            env = escape_html(&env),
        ));
    }

    format!(
        r#"<label class="env-switch">
            <span>Environment</span>
            <select onchange="location = this.value">{options}</select>
        </label>"#,
        options = options
    )
}

async fn list_secrets(
    pool: &PgPool,
    user_id: Uuid,
    project: &str,
    env: &str,
    filter: &SecretFilter,
) -> Result<Vec<SecretListRow>, AppError> {
    let (project_id, _) = require_project_role(pool, project, user_id).await?;

    let mut query = String::from(
        "SELECT path, key, latest_version, \
         to_char(updated_at at time zone 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') as updated_at \
         FROM secrets WHERE project_id = $1 AND env = $2 AND deleted_at IS NULL",
    );
    let mut params: Vec<String> = Vec::new();

    if let Some(path) = filter.path.as_ref().filter(|value| !value.is_empty()) {
        query.push_str(" AND path = $3");
        params.push(path.clone());
    }
    if let Some(key) = filter.key.as_ref().filter(|value| !value.is_empty()) {
        query.push_str(if params.is_empty() { " AND key ILIKE $3" } else { " AND key ILIKE $4" });
        params.push(format!("%{}%", key));
    }

    query.push_str(" ORDER BY path, key");

    let mut sql = sqlx::query(&query).bind(project_id).bind(env);
    for param in params {
        sql = sql.bind(param);
    }

    let rows = sql
        .fetch_all(pool)
        .await
        .map_err(|_| AppError::internal("failed to list secrets"))?;

    Ok(rows
        .into_iter()
        .map(|row| SecretListRow {
            path: row.get("path"),
            key: row.get("key"),
            latest_version: row.get("latest_version"),
            updated_at: row.get("updated_at"),
        })
        .collect())
}

async fn render_secret_detail(
    state: &AppState,
    ctx: &PageContext,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
    csrf: &str,
) -> Result<String, AppError> {
    let detail = load_secret_latest(state, ctx.user.id, project, env, path, key).await?;
    let versions = list_versions(&state.pool, ctx.user.id, project, env, path, key).await?;

    let mut version_rows = String::new();
    for version in &versions {
        let url = format!(
            "/ui/projects/{}/envs/{}/secrets/{}/{}/versions/{}",
            escape_html(project),
            escape_html(env),
            escape_html(path),
            escape_html(key),
            version.version,
        );
        version_rows.push_str(&format!(
            r#"<li>
                <a href="{url}">v{version}</a>
                <span class="muted">{created}</span>
            </li>"#,
            url = url,
            version = version.version,
            created = escape_html(&version.created_at),
        ));
    }

    Ok(format!(
        r#"<section class="section">
            <div class="section-header">
                <div>
                    <p class="eyebrow">{project} · {env}</p>
                    <h1>{path} / {key}</h1>
                    <p class="subtle">Latest version v{version}, created {created}.</p>
                </div>
                <a class="btn" href="/ui/projects/{project}/envs/{env}/secrets">Back to list</a>
            </div>
            <div class="panel split">
                <div>
                    <h3>Secret value</h3>
                    <div class="secret-box">
                        <textarea class="secret-value" data-hidden="true" readonly>{value}</textarea>
                        <div class="secret-actions">
                            <button class="btn tiny" type="button" data-toggle-secret>Show</button>
                            <button class="btn tiny" type="button" data-copy-secret>Copy</button>
                        </div>
                    </div>
                    <form method="post" action="/ui/projects/{project}/envs/{env}/secrets/{path}/{key}" class="form-grid">
                        <input type="hidden" name="csrf_token" value="{csrf}">
                        <input type="hidden" name="action" value="update">
                        <label>
                            <span>Update value</span>
                            <textarea name="value" rows="4" placeholder="New secret value" required></textarea>
                        </label>
                        <button class="btn primary" type="submit">Create new version</button>
                    </form>
                </div>
                <div>
                    <h3>Version history</h3>
                    <ul class="version-list">{version_rows}</ul>
                    <form method="post" action="/ui/projects/{project}/envs/{env}/secrets/{path}/{key}" class="danger-zone">
                        <input type="hidden" name="csrf_token" value="{csrf}">
                        <input type="hidden" name="action" value="delete">
                        <button class="btn danger" type="submit">Delete secret</button>
                        <p class="muted">This is a soft delete. ESO fetch returns 404.</p>
                    </form>
                </div>
            </div>
        </section>"#,
        project = escape_html(project),
        env = escape_html(env),
        path = escape_html(path),
        key = escape_html(key),
        version = detail.version,
        created = escape_html(&detail.created_at),
        value = escape_html(&detail.value),
        version_rows = version_rows,
        csrf = csrf,
    ))
}

async fn render_secret_versions(
    state: &AppState,
    ctx: &PageContext,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
) -> Result<String, AppError> {
    let versions = list_versions(&state.pool, ctx.user.id, project, env, path, key).await?;
    let mut rows = String::new();
    for version in versions {
        let url = format!(
            "/ui/projects/{}/envs/{}/secrets/{}/{}/versions/{}",
            escape_html(project),
            escape_html(env),
            escape_html(path),
            escape_html(key),
            version.version,
        );
        rows.push_str(&format!(
            r#"<tr>
                <td><a href="{url}">v{version}</a></td>
                <td class="muted">{created}</td>
                <td class="muted">{actor}</td>
            </tr>"#,
            url = url,
            version = version.version,
            created = escape_html(&version.created_at),
            actor = version
                .created_by
                .map(|id| id.to_string())
                .unwrap_or_else(|| "system".to_string()),
        ));
    }

    Ok(format!(
        r#"<section class="section">
            <div class="section-header">
                <div>
                    <p class="eyebrow">{project} · {env}</p>
                    <h1>{path} / {key}</h1>
                    <p class="subtle">All stored versions for this secret.</p>
                </div>
                <a class="btn" href="/ui/projects/{project}/envs/{env}/secrets/{path}/{key}">Back to latest</a>
            </div>
            <div class="panel">
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Version</th>
                                <th>Created</th>
                                <th>Actor</th>
                            </tr>
                        </thead>
                        <tbody>
                            {rows}
                        </tbody>
                    </table>
                </div>
            </div>
        </section>"#,
        project = escape_html(project),
        env = escape_html(env),
        path = escape_html(path),
        key = escape_html(key),
        rows = rows,
    ))
}

async fn render_secret_version_detail(
    state: &AppState,
    ctx: &PageContext,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
    version: i32,
) -> Result<String, AppError> {
    let detail = load_secret_version(state, ctx.user.id, project, env, path, key, version).await?;
    Ok(format!(
        r#"<section class="section">
            <div class="section-header">
                <div>
                    <p class="eyebrow">{project} · {env}</p>
                    <h1>{path} / {key}</h1>
                    <p class="subtle">Version v{version}, created {created}.</p>
                </div>
                <a class="btn" href="/ui/projects/{project}/envs/{env}/secrets/{path}/{key}">Back to latest</a>
            </div>
            <div class="panel">
                <div class="secret-box">
                    <textarea class="secret-value" data-hidden="true" readonly>{value}</textarea>
                    <div class="secret-actions">
                        <button class="btn tiny" type="button" data-toggle-secret>Show</button>
                        <button class="btn tiny" type="button" data-copy-secret>Copy</button>
                    </div>
                </div>
            </div>
        </section>"#,
        project = escape_html(project),
        env = escape_html(env),
        path = escape_html(path),
        key = escape_html(key),
        version = version,
        created = escape_html(&detail.created_at),
        value = escape_html(&detail.value),
    ))
}

async fn load_secret_latest(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
) -> Result<SecretDetail, AppError> {
    let (project_id, _) = require_project_role(&state.pool, project, user_id).await?;
    let row = sqlx::query(
        "SELECT s.id as secret_id, s.latest_version, sv.ciphertext, sv.nonce, sv.enc_dek, \
             sv.dek_nonce, sv.kek_id, \
             to_char(sv.created_at at time zone 'utc', $6) as created_at \
         FROM secrets s \
         JOIN secret_versions sv ON sv.secret_id = s.id AND sv.version = s.latest_version \
         WHERE s.project_id = $1 AND s.env = $2 AND s.path = $3 AND s.key = $4 AND s.deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(env)
    .bind(path)
    .bind(key)
    .bind(DATE_FORMAT)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| AppError::internal("failed to load secret"))?;

    let row = row.ok_or_else(|| AppError::not_found("secret not found"))?;
    let secret_id: Uuid = row
        .try_get("secret_id")
        .map_err(|_| AppError::internal("failed to read secret id"))?;
    let latest_version: i32 = row
        .try_get("latest_version")
        .map_err(|_| AppError::internal("failed to read version"))?;

    let payload = encrypted_from_row(&row)?;
    let secret_id_str = secret_id.to_string();
    let aad = SecretAad {
        project_slug: project,
        env,
        path,
        key,
        version: latest_version as u64,
        secret_id: &secret_id_str,
    };
    let plaintext = crypto::decrypt(&payload, &aad, &state.keks)
        .map_err(|_| AppError::internal("failed to decrypt secret"))?;
    let value =
        String::from_utf8(plaintext).map_err(|_| AppError::internal("invalid secret encoding"))?;

    let created_at: String = row
        .try_get("created_at")
        .map_err(|_| AppError::internal("failed to read timestamp"))?;

    Ok(SecretDetail {
        value,
        version: latest_version,
        created_at,
    })
}

async fn load_secret_version(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
    version: i32,
) -> Result<SecretDetail, AppError> {
    let (project_id, _) = require_project_role(&state.pool, project, user_id).await?;
    let row = sqlx::query(
        "SELECT s.id as secret_id, sv.ciphertext, sv.nonce, sv.enc_dek, sv.dek_nonce, sv.kek_id, \
            to_char(sv.created_at at time zone 'utc', $6) as created_at \
         FROM secrets s \
         JOIN secret_versions sv ON sv.secret_id = s.id AND sv.version = $5 \
         WHERE s.project_id = $1 AND s.env = $2 AND s.path = $3 AND s.key = $4 AND s.deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(env)
    .bind(path)
    .bind(key)
    .bind(version)
    .bind(DATE_FORMAT)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| AppError::internal("failed to load secret version"))?;

    let row = row.ok_or_else(|| AppError::not_found("secret not found"))?;
    let secret_id: Uuid = row
        .try_get("secret_id")
        .map_err(|_| AppError::internal("failed to read secret id"))?;
    let payload = encrypted_from_row(&row)?;
    let secret_id_str = secret_id.to_string();
    let aad = SecretAad {
        project_slug: project,
        env,
        path,
        key,
        version: version as u64,
        secret_id: &secret_id_str,
    };
    let plaintext = crypto::decrypt(&payload, &aad, &state.keks)
        .map_err(|_| AppError::internal("failed to decrypt secret"))?;
    let value =
        String::from_utf8(plaintext).map_err(|_| AppError::internal("invalid secret encoding"))?;

    let created_at: String = row
        .try_get("created_at")
        .map_err(|_| AppError::internal("failed to read timestamp"))?;

    Ok(SecretDetail {
        value,
        version,
        created_at,
    })
}

async fn list_versions(
    pool: &PgPool,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
) -> Result<Vec<SecretVersionRow>, AppError> {
    let (project_id, _) = require_project_role(pool, project, user_id).await?;
    let row = sqlx::query(
        "SELECT id FROM secrets \
         WHERE project_id = $1 AND env = $2 AND path = $3 AND key = $4 AND deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(env)
    .bind(path)
    .bind(key)
    .fetch_optional(pool)
    .await
    .map_err(|_| AppError::internal("failed to load secret"))?;

    let row = row.ok_or_else(|| AppError::not_found("secret not found"))?;
    let secret_id: Uuid = row
        .try_get("id")
        .map_err(|_| AppError::internal("failed to read secret id"))?;

    let rows = sqlx::query(
        "SELECT version, created_by, to_char(created_at at time zone 'utc', $2) as created_at \
         FROM secret_versions WHERE secret_id = $1 ORDER BY version DESC",
    )
    .bind(secret_id)
    .bind(DATE_FORMAT)
    .fetch_all(pool)
    .await
    .map_err(|_| AppError::internal("failed to list versions"))?;

    Ok(rows
        .into_iter()
        .map(|row| SecretVersionRow {
            version: row.get("version"),
            created_by: row.get("created_by"),
            created_at: row.get("created_at"),
        })
        .collect())
}

async fn create_secret(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    payload: &CreateSecretForm,
) -> Result<(), AppError> {
    if payload.path.trim().is_empty() || payload.key.trim().is_empty() {
        return Err(AppError::unprocessable("path and key are required"));
    }
    if payload.value.is_empty() {
        return Err(AppError::unprocessable("value is required"));
    }

    let (project_id, role) = require_project_role(&state.pool, project, user_id).await?;
    ensure_write_role(role)?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|_| AppError::internal("failed to start transaction"))?;

    let existing = sqlx::query(
        "SELECT id FROM secrets \
         WHERE project_id = $1 AND env = $2 AND path = $3 AND key = $4 AND deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(env)
    .bind(&payload.path)
    .bind(&payload.key)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| AppError::internal("failed to check secret"))?;

    if existing.is_some() {
        return Err(AppError::conflict("secret already exists"));
    }

    let secret_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO secrets (id, project_id, env, path, key, latest_version, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, 1, now(), now())",
    )
    .bind(secret_id)
    .bind(project_id)
    .bind(env)
    .bind(&payload.path)
    .bind(&payload.key)
    .execute(&mut *tx)
    .await
    .map_err(|_| AppError::internal("failed to create secret"))?;

    let secret_id_str = secret_id.to_string();
    let aad = SecretAad {
        project_slug: project,
        env,
        path: &payload.path,
        key: &payload.key,
        version: 1,
        secret_id: &secret_id_str,
    };
    let encrypted = crypto::encrypt(payload.value.as_bytes(), &aad, &state.keks)
        .map_err(|_| AppError::internal("failed to encrypt secret"))?;

    insert_version(&mut tx, secret_id, 1, user_id, &encrypted).await?;
    tx.commit()
        .await
        .map_err(|_| AppError::internal("failed to commit secret"))?;
    Ok(())
}

async fn update_secret(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
    value: Option<String>,
) -> Result<(), AppError> {
    let Some(value) = value else {
        return Err(AppError::unprocessable("value is required"));
    };
    if value.is_empty() {
        return Err(AppError::unprocessable("value is required"));
    }

    let (project_id, role) = require_project_role(&state.pool, project, user_id).await?;
    ensure_write_role(role)?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|_| AppError::internal("failed to start transaction"))?;

    let row = sqlx::query(
        "SELECT id, latest_version FROM secrets \
         WHERE project_id = $1 AND env = $2 AND path = $3 AND key = $4 AND deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(env)
    .bind(path)
    .bind(key)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| AppError::internal("failed to load secret"))?;

    let row = row.ok_or_else(|| AppError::not_found("secret not found"))?;
    let secret_id: Uuid = row
        .try_get("id")
        .map_err(|_| AppError::internal("failed to read secret id"))?;
    let latest_version: i32 = row
        .try_get("latest_version")
        .map_err(|_| AppError::internal("failed to read version"))?;
    let next_version = latest_version + 1;

    let secret_id_str = secret_id.to_string();
    let aad = SecretAad {
        project_slug: project,
        env,
        path,
        key,
        version: next_version as u64,
        secret_id: &secret_id_str,
    };
    let encrypted = crypto::encrypt(value.as_bytes(), &aad, &state.keks)
        .map_err(|_| AppError::internal("failed to encrypt secret"))?;
    insert_version(&mut tx, secret_id, next_version, user_id, &encrypted).await?;

    sqlx::query("UPDATE secrets SET latest_version = $1, updated_at = now() WHERE id = $2")
        .bind(next_version)
        .bind(secret_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| AppError::internal("failed to update secret"))?;

    tx.commit()
        .await
        .map_err(|_| AppError::internal("failed to commit secret"))?;
    Ok(())
}

async fn delete_secret(
    state: &AppState,
    user_id: Uuid,
    project: &str,
    env: &str,
    path: &str,
    key: &str,
) -> Result<(), AppError> {
    let (project_id, role) = require_project_role(&state.pool, project, user_id).await?;
    ensure_write_role(role)?;

    let result = sqlx::query(
        "UPDATE secrets SET deleted_at = now(), updated_at = now() \
         WHERE project_id = $1 AND env = $2 AND path = $3 AND key = $4 AND deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(env)
    .bind(path)
    .bind(key)
    .execute(&state.pool)
    .await
    .map_err(|_| AppError::internal("failed to delete secret"))?;

    if result.rows_affected() == 0 {
        return Err(AppError::not_found("secret not found"));
    }

    Ok(())
}

fn parse_secret_rest(rest: &str) -> Result<SecretRest, AppError> {
    let mut segments = rest
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    if segments.len() < 2 {
        return Err(AppError::bad_request("path must include key"));
    }

    if segments.last() == Some(&"versions") {
        segments.pop();
        let (path, key) = split_path_key(&segments)?;
        return Ok(SecretRest::Versions { path, key });
    }

    if segments.len() >= 3 && segments.get(segments.len() - 2) == Some(&"versions") {
        let version_str = segments.pop().unwrap();
        segments.pop();
        let version: i32 = version_str
            .parse()
            .map_err(|_| AppError::bad_request("invalid version"))?;
        let (path, key) = split_path_key(&segments)?;
        return Ok(SecretRest::Version { path, key, version });
    }

    let (path, key) = split_path_key(&segments)?;
    Ok(SecretRest::Secret { path, key })
}

fn split_path_key(segments: &[&str]) -> Result<(String, String), AppError> {
    if segments.len() < 2 {
        return Err(AppError::bad_request("path must include key"));
    }
    let key = segments[segments.len() - 1].to_string();
    let path = segments[..segments.len() - 1].join("/");
    Ok((path, key))
}

async fn list_members(
    pool: &PgPool,
    user_id: Uuid,
    project: &str,
) -> Result<Vec<MemberRow>, AppError> {
    let (project_id, _) = require_project_role(pool, project, user_id).await?;
    let rows = sqlx::query(
        "SELECT u.id, u.email, pm.role FROM project_members pm \
         JOIN users u ON u.id = pm.user_id \
         WHERE pm.project_id = $1 ORDER BY u.email",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await
    .map_err(|_| AppError::internal("failed to list members"))?;

    rows.into_iter()
        .map(|row| {
            let role_str: String = row
                .try_get("role")
                .map_err(|_| AppError::internal("failed to read role"))?;
            let role = Role::from_str(&role_str).map_err(|_| AppError::internal("invalid role"))?;
            Ok(MemberRow {
                user_id: row.get("id"),
                email: row.get("email"),
                role,
            })
        })
        .collect()
}

async fn add_member(
    pool: &PgPool,
    actor_id: Uuid,
    project: &str,
    email: &str,
    role: &str,
) -> Result<(), AppError> {
    let (project_id, actor_role) = require_project_role(pool, project, actor_id).await?;
    if actor_role != Role::Owner {
        return Err(AppError::forbidden("only owners can add members"));
    }

    let role = Role::from_str(role).map_err(|_| AppError::unprocessable("invalid role"))?;

    let row = sqlx::query("SELECT id FROM users WHERE email = $1")
        .bind(email)
        .fetch_optional(pool)
        .await
        .map_err(|_| AppError::internal("failed to find user"))?;

    let row = row.ok_or_else(|| AppError::not_found("user not found"))?;
    let user_id: Uuid = row
        .try_get("id")
        .map_err(|_| AppError::internal("failed to read user id"))?;

    sqlx::query(
        "INSERT INTO project_members (project_id, user_id, role) \
         VALUES ($1, $2, $3) ON CONFLICT (project_id, user_id) DO UPDATE SET role = excluded.role",
    )
    .bind(project_id)
    .bind(user_id)
    .bind(role.as_str())
    .execute(pool)
    .await
    .map_err(|_| AppError::internal("failed to add member"))?;

    Ok(())
}

async fn update_member_role(
    pool: &PgPool,
    actor_id: Uuid,
    project: &str,
    user_id: Uuid,
    role: &str,
) -> Result<(), AppError> {
    let (project_id, actor_role) = require_project_role(pool, project, actor_id).await?;
    if actor_role != Role::Owner {
        return Err(AppError::forbidden("only owners can update roles"));
    }

    let role = Role::from_str(role).map_err(|_| AppError::unprocessable("invalid role"))?;

    let result = sqlx::query(
        "UPDATE project_members SET role = $1 WHERE project_id = $2 AND user_id = $3",
    )
    .bind(role.as_str())
    .bind(project_id)
    .bind(user_id)
    .execute(pool)
    .await
    .map_err(|_| AppError::internal("failed to update member"))?;

    if result.rows_affected() == 0 {
        return Err(AppError::not_found("member not found"));
    }

    Ok(())
}

async fn remove_member(
    pool: &PgPool,
    actor_id: Uuid,
    project: &str,
    user_id: Uuid,
) -> Result<(), AppError> {
    let (project_id, actor_role) = require_project_role(pool, project, actor_id).await?;
    if actor_role != Role::Owner {
        return Err(AppError::forbidden("only owners can remove members"));
    }

    let result = sqlx::query("DELETE FROM project_members WHERE project_id = $1 AND user_id = $2")
        .bind(project_id)
        .bind(user_id)
        .execute(pool)
        .await
        .map_err(|_| AppError::internal("failed to remove member"))?;

    if result.rows_affected() == 0 {
        return Err(AppError::not_found("member not found"));
    }

    Ok(())
}

async fn list_api_keys(
    pool: &PgPool,
    user_id: Uuid,
    project: &str,
) -> Result<Vec<ApiKeyRow>, AppError> {
    let (project_id, _) = require_project_role(pool, project, user_id).await?;

    let rows = sqlx::query(
        "SELECT id, name, scopes, \
            to_char(created_at at time zone 'utc', $2) as created_at, \
            CASE WHEN expires_at IS NULL THEN NULL ELSE to_char(expires_at at time zone 'utc', $2) END as expires_at, \
            CASE WHEN last_used_at IS NULL THEN NULL ELSE to_char(last_used_at at time zone 'utc', $2) END as last_used_at \
         FROM api_keys WHERE project_id = $1 ORDER BY created_at DESC",
    )
    .bind(project_id)
    .bind(DATE_FORMAT)
    .fetch_all(pool)
    .await
    .map_err(|_| AppError::internal("failed to list api keys"))?;

    Ok(rows
        .into_iter()
        .map(|row| ApiKeyRow {
            id: row.get("id"),
            name: row.get("name"),
            scopes: row.get("scopes"),
            created_at: row.get("created_at"),
            expires_at: row.get("expires_at"),
            last_used_at: row.get("last_used_at"),
        })
        .collect())
}

async fn create_api_key(
    pool: &PgPool,
    user_id: Uuid,
    project: &str,
    payload: ApiKeyCreateForm,
) -> Result<String, AppError> {
    let (project_id, role) = require_project_role(pool, project, user_id).await?;
    ensure_owner_or_maintainer(role)?;

    let scopes = payload.scopes.unwrap_or_default();
    validate_scopes(&scopes)?;
    if payload.name.trim().is_empty() {
        return Err(AppError::unprocessable("name is required"));
    }

    let (id, token, hash) = generate_api_token()?;

    sqlx::query(
        "INSERT INTO api_keys (id, project_id, created_by, name, token_hash, scopes, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz)",
    )
    .bind(id)
    .bind(project_id)
    .bind(user_id)
    .bind(payload.name)
    .bind(hash.into_bytes())
    .bind(scopes)
    .bind(payload.expires_at)
    .execute(pool)
    .await
    .map_err(|_| AppError::internal("failed to create api key"))?;

    Ok(token)
}

async fn delete_api_key(
    pool: &PgPool,
    user_id: Uuid,
    project: &str,
    key_id: Uuid,
) -> Result<(), AppError> {
    let (project_id, role) = require_project_role(pool, project, user_id).await?;
    ensure_owner_or_maintainer(role)?;

    let result = sqlx::query("DELETE FROM api_keys WHERE id = $1 AND project_id = $2")
        .bind(key_id)
        .bind(project_id)
        .execute(pool)
        .await
        .map_err(|_| AppError::internal("failed to delete api key"))?;

    if result.rows_affected() == 0 {
        return Err(AppError::not_found("api key not found"));
    }

    Ok(())
}

fn validate_scopes(scopes: &[String]) -> Result<(), AppError> {
    if scopes.is_empty() {
        return Err(AppError::unprocessable("scopes must not be empty"));
    }
    let allowed = [
        SCOPE_SECRETS_READ,
        SCOPE_SECRETS_WRITE,
        SCOPE_SECRETS_ADMIN,
        SCOPE_ESO_READ,
    ];
    let mut seen = HashSet::new();
    for scope in scopes {
        if !allowed.contains(&scope.as_str()) {
            return Err(AppError::unprocessable(format!("invalid scope: {scope}")));
        }
        if !seen.insert(scope) {
            return Err(AppError::unprocessable(format!("duplicate scope: {scope}")));
        }
    }
    Ok(())
}

fn generate_api_token() -> Result<(Uuid, String, String), AppError> {
    let id = Uuid::new_v4();
    let mut secret_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret_bytes);
    let token = format!("{id}.{secret}");
    let hash = auth::hash_password(&secret)?;
    Ok((id, token, hash))
}

fn ensure_owner_or_maintainer(role: Role) -> Result<(), AppError> {
    match role {
        Role::Owner | Role::Maintainer => Ok(()),
        _ => Err(AppError::forbidden("insufficient role")),
    }
}

fn ensure_write_role(role: Role) -> Result<(), AppError> {
    match role {
        Role::Owner | Role::Maintainer => Ok(()),
        _ => Err(AppError::forbidden("insufficient role")),
    }
}

async fn require_project_role(
    pool: &PgPool,
    project_slug: &str,
    user_id: Uuid,
) -> Result<(Uuid, Role), AppError> {
    let row = sqlx::query(
        "SELECT p.id as project_id, pm.role \
         FROM projects p \
         JOIN project_members pm ON pm.project_id = p.id \
         WHERE p.slug = $1 AND pm.user_id = $2",
    )
    .bind(project_slug)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| AppError::internal("failed to load project membership"))?;

    let row = row.ok_or_else(|| AppError::not_found("project not found"))?;
    let project_id: Uuid = row
        .try_get("project_id")
        .map_err(|_| AppError::internal("failed to read project id"))?;
    let role_str: String = row
        .try_get("role")
        .map_err(|_| AppError::internal("failed to read role"))?;
    let role = Role::from_str(&role_str).map_err(|_| AppError::internal("invalid role"))?;

    Ok((project_id, role))
}

fn encrypted_from_row(row: &sqlx::postgres::PgRow) -> Result<crypto::EncryptedSecret, AppError> {
    let ciphertext: Vec<u8> = row
        .try_get("ciphertext")
        .map_err(|_| AppError::internal("failed to read ciphertext"))?;
    let nonce: Vec<u8> = row
        .try_get("nonce")
        .map_err(|_| AppError::internal("failed to read nonce"))?;
    let enc_dek: Vec<u8> = row
        .try_get("enc_dek")
        .map_err(|_| AppError::internal("failed to read enc_dek"))?;
    let dek_nonce: Vec<u8> = row
        .try_get("dek_nonce")
        .map_err(|_| AppError::internal("failed to read dek nonce"))?;
    let kek_id: String = row
        .try_get("kek_id")
        .map_err(|_| AppError::internal("failed to read kek id"))?;

    Ok(crypto::EncryptedSecret {
        ciphertext,
        nonce: bytes_to_nonce(nonce)?,
        enc_dek,
        enc_dek_nonce: bytes_to_nonce(dek_nonce)?,
        kek_id,
    })
}

fn bytes_to_nonce(bytes: Vec<u8>) -> Result<[u8; 12], AppError> {
    if bytes.len() != 12 {
        return Err(AppError::internal("invalid nonce length"));
    }
    let mut out = [0u8; 12];
    out.copy_from_slice(&bytes);
    Ok(out)
}

async fn insert_version(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    secret_id: Uuid,
    version: i32,
    created_by: Uuid,
    encrypted: &crypto::EncryptedSecret,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO secret_versions \
         (secret_id, version, ciphertext, nonce, enc_dek, dek_nonce, algo, kek_id, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(secret_id)
    .bind(version)
    .bind(&encrypted.ciphertext)
    .bind(&encrypted.nonce[..])
    .bind(&encrypted.enc_dek)
    .bind(&encrypted.enc_dek_nonce[..])
    .bind(ALGO_NAME)
    .bind(&encrypted.kek_id)
    .bind(created_by)
    .execute(&mut **tx)
    .await
    .map_err(|_| AppError::internal("failed to insert secret version"))?;
    Ok(())
}


fn role_select_options(selected: Option<Role>) -> String {
    let options = [Role::Owner, Role::Maintainer, Role::Reader, Role::EsoReader];
    options
        .iter()
        .map(|role| {
            let selected_attr = if selected == Some(*role) { "selected" } else { "" };
            format!(
                r#"<option value="{value}" {selected}>{label}</option>"#,
                value = role.as_str(),
                selected = selected_attr,
                label = role.as_str(),
            )
        })
        .collect::<Vec<_>>()
        .join("")
}

fn render_page(
    title: &str,
    ctx: Option<(&PageContext, &str)>,
    body: &str,
    notice: Option<&str>,
    error: Option<&str>,
) -> String {
    let (nav, user, project_switcher) = if let Some((ctx, _csrf)) = ctx {
        let project_switcher = render_project_switcher(ctx);
        let nav = render_side_nav(ctx.active_project.as_ref());
        (
            nav,
            format!(
                r#"<div class="user-pill">
                    <span>{}</span>
                    <form method="post" action="/ui/logout">
                        <button class="btn tiny" type="submit">Sign out</button>
                    </form>
                </div>"#,
                escape_html(&ctx.user.email)
            ),
            project_switcher,
        )
    } else {
        (String::new(), String::new(), String::new())
    };

    let notice_html = notice.map_or(String::new(), |message| {
        format!(r#"<div class="banner success">{}</div>"#, escape_html(message))
    });
    let error_html = error.map_or(String::new(), |message| {
        format!(r#"<div class="banner danger">{}</div>"#, escape_html(message))
    });

    let script = r#"
        import { start } from "https://cdn.jsdelivr.net/npm/@datastar/core/+esm";
        start();

        const toggleButtons = document.querySelectorAll('[data-toggle-secret]');
        toggleButtons.forEach((btn) => {
            btn.addEventListener('click', () => {
                const area = btn.closest('.secret-box')?.querySelector('.secret-value');
                if (!area) return;
                const hidden = area.getAttribute('data-hidden') === 'true';
                area.setAttribute('data-hidden', hidden ? 'false' : 'true');
                btn.textContent = hidden ? 'Hide' : 'Show';
            });
        });
        const copyButtons = document.querySelectorAll('[data-copy-secret]');
        copyButtons.forEach((btn) => {
            btn.addEventListener('click', async () => {
                const area = btn.closest('.secret-box')?.querySelector('.secret-value');
                if (!area) return;
                await navigator.clipboard.writeText(area.value);
                btn.textContent = 'Copied';
                setTimeout(() => (btn.textContent = 'Copy'), 1200);
            });
        });
        const tokenCopy = document.querySelector('[data-copy-token]');
        if (tokenCopy) {
            tokenCopy.addEventListener('click', async () => {
                const token = document.querySelector('[data-token] code')?.textContent || '';
                await navigator.clipboard.writeText(token);
                tokenCopy.textContent = 'Copied';
                setTimeout(() => (tokenCopy.textContent = 'Copy'), 1200);
            });
        }
    "#;

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{title}</title>
    <style>
        :root {{
            --bg: #f4efe7;
            --bg-2: #efe4d8;
            --ink: #211a16;
            --muted: #6a5f57;
            --card: #ffffff;
            --border: #e2d3c4;
            --accent: #0f6b6d;
            --accent-2: #f08c3a;
            --danger: #b84b3a;
            --shadow: 0 20px 50px rgba(24, 18, 12, 0.12);
        }}
        * {{ box-sizing: border-box; }}
        body {{
            margin: 0;
            font-family: "Space Grotesk", "Avenir Next", "Avenir", "Trebuchet MS", sans-serif;
            color: var(--ink);
            background: radial-gradient(circle at top left, #f9f4ee 0%, var(--bg) 45%, var(--bg-2) 100%);
            min-height: 100vh;
        }}
        a {{ color: inherit; text-decoration: none; }}
        h1, h2, h3 {{ margin: 0 0 0.4rem; font-weight: 600; }}
        p {{ margin: 0 0 1rem; line-height: 1.5; }}
        .app-shell {{ display: grid; grid-template-columns: 240px 1fr; min-height: 100vh; }}
        .topbar {{ display: flex; align-items: center; justify-content: space-between; padding: 1.5rem 2rem; border-bottom: 1px solid var(--border); background: rgba(255,255,255,0.7); backdrop-filter: blur(14px); position: sticky; top: 0; z-index: 10; }}
        .brand {{ font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase; }}
        .sidebar {{ padding: 2rem 1.5rem; border-right: 1px solid var(--border); background: rgba(255,255,255,0.65); }}
        .nav-link {{ display: block; padding: 0.6rem 0.8rem; border-radius: 0.8rem; margin-bottom: 0.4rem; color: var(--muted); }}
        .nav-link.active {{ background: var(--accent); color: #fff; }}
        .content {{ padding: 2rem; animation: rise 0.6s ease; }}
        .section {{ margin-bottom: 2rem; }}
        .section-header {{ display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }}
        .panel {{ background: var(--card); border: 1px solid var(--border); border-radius: 1.2rem; padding: 1.5rem; box-shadow: var(--shadow); }}
        .panel.split {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 1.5rem; }}
        .project-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1rem; }}
        .project-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 1rem; padding: 1rem; box-shadow: var(--shadow); display: flex; justify-content: space-between; align-items: center; animation: floatIn 0.5s ease both; }}
        .pill {{ padding: 0.2rem 0.6rem; border-radius: 999px; background: rgba(15,107,109,0.12); color: var(--accent); font-size: 0.8rem; text-transform: uppercase; }}
        .eyebrow {{ text-transform: uppercase; letter-spacing: 0.15em; font-size: 0.7rem; color: var(--muted); margin-bottom: 0.4rem; }}
        .subtle {{ color: var(--muted); }}
        .form-grid {{ display: grid; gap: 0.9rem; }}
        label span {{ display: block; font-size: 0.85rem; margin-bottom: 0.35rem; color: var(--muted); }}
        input, select, textarea {{ width: 100%; padding: 0.7rem 0.8rem; border-radius: 0.7rem; border: 1px solid var(--border); background: #fff; font: inherit; }}
        textarea {{ resize: vertical; min-height: 120px; }}
        button {{ font: inherit; }}
        .btn {{ padding: 0.6rem 1rem; border-radius: 999px; border: 1px solid var(--border); background: #fff; cursor: pointer; }}
        .btn.primary {{ background: var(--accent); color: #fff; border-color: var(--accent); }}
        .btn.danger {{ background: var(--danger); border-color: var(--danger); color: #fff; }}
        .btn.ghost {{ background: transparent; }}
        .btn.tiny {{ padding: 0.35rem 0.7rem; font-size: 0.85rem; }}
        .banner {{ padding: 0.6rem 1rem; border-radius: 0.8rem; margin-bottom: 1rem; }}
        .banner.success {{ background: rgba(15,107,109,0.12); color: var(--accent); }}
        .banner.danger {{ background: rgba(184,75,58,0.14); color: var(--danger); }}
        .filter-bar {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 0.8rem; align-items: end; }}
        .table-wrap {{ overflow-x: auto; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ text-align: left; padding: 0.75rem; border-bottom: 1px solid var(--border); font-size: 0.95rem; }}
        tr {{ animation: floatIn 0.5s ease both; }}
        .actions {{ text-align: right; }}
        .link {{ color: var(--accent); font-weight: 600; }}
        .secret-box {{ display: grid; gap: 0.8rem; }}
        .secret-value[data-hidden="true"] {{ filter: blur(6px); color: transparent; text-shadow: 0 0 8px rgba(0,0,0,0.5); }}
        .secret-actions {{ display: flex; gap: 0.5rem; }}
        .version-list {{ list-style: none; padding: 0; margin: 0; display: grid; gap: 0.6rem; }}
        .version-list li {{ display: flex; justify-content: space-between; padding: 0.5rem 0.8rem; border-radius: 0.8rem; background: rgba(15,107,109,0.08); }}
        .danger-zone {{ margin-top: 1.5rem; padding-top: 1rem; border-top: 1px dashed var(--border); }}
        .token-box {{ display: flex; gap: 1rem; align-items: center; padding: 1rem; border-radius: 0.8rem; border: 1px dashed var(--accent); background: rgba(15,107,109,0.08); }}
        .auth-card {{ max-width: 420px; margin: 8vh auto; padding: 2rem; border-radius: 1.5rem; background: var(--card); box-shadow: var(--shadow); }}
        .auth-header {{ margin-bottom: 1.5rem; }}
        .user-pill {{ display: flex; align-items: center; gap: 0.8rem; background: rgba(255,255,255,0.7); padding: 0.4rem 0.8rem; border-radius: 999px; border: 1px solid var(--border); }}
        .project-switcher select {{ margin-left: 0.5rem; }}
        .inline {{ display: flex; gap: 0.4rem; align-items: center; }}
        .hint {{ margin-top: 1.5rem; color: var(--muted); }}

        @keyframes rise {{
            from {{ opacity: 0; transform: translateY(10px); }}
            to {{ opacity: 1; transform: translateY(0); }}
        }}
        @keyframes floatIn {{
            from {{ opacity: 0; transform: translateY(12px); }}
            to {{ opacity: 1; transform: translateY(0); }}
        }}
        @media (max-width: 960px) {{
            .app-shell {{ grid-template-columns: 1fr; }}
            .sidebar {{ display: none; }}
        }}
    </style>
</head>
<body>
    <div class="topbar">
        <div class="brand">Enigma</div>
        {project_switcher}
        {user}
    </div>
    {notice_html}
    {error_html}
    <div class="app-shell">
        {nav}
        <main class="content">{body}</main>
    </div>
    <script type="module">{script}</script>
</body>
</html>"#,
        title = escape_html(title),
        nav = nav,
        body = body,
        user = user,
        project_switcher = project_switcher,
        notice_html = notice_html,
        error_html = error_html,
        script = script,
    )
}

fn render_project_switcher(ctx: &PageContext) -> String {
    if ctx.projects.is_empty() {
        return String::new();
    }

    let mut options = String::new();
    for project in &ctx.projects {
        let env = default_envs().get(0).cloned().unwrap_or_else(|| "dev".to_string());
        let url = format!(
            "/ui/projects/{}/envs/{}/secrets",
            escape_html(&project.slug),
            escape_html(&env)
        );
        let selected = ctx
            .active_project
            .as_ref()
            .map(|active| active.slug == project.slug)
            .unwrap_or(false);
        let selected_attr = if selected { "selected" } else { "" };
        options.push_str(&format!(
            r#"<option value="{url}" {selected}>{name}</option>"#,
            url = url,
            selected = selected_attr,
            name = escape_html(&project.name),
        ));
    }

    format!(
        r#"<div class="project-switcher">
            <label>
                <span class="subtle">Project</span>
                <select onchange="location = this.value">{options}</select>
            </label>
        </div>"#,
        options = options
    )
}

fn render_side_nav(active_project: Option<&ProjectSummary>) -> String {
    let Some(project) = active_project else {
        return String::new();
    };
    let env = default_envs().get(0).cloned().unwrap_or_else(|| "dev".to_string());
    let base = format!("/ui/projects/{}/envs/{}/secrets", escape_html(&project.slug), escape_html(&env));

    format!(
        r#"<aside class="sidebar">
            <h3>{name}</h3>
            <a class="nav-link active" href="{base}">Secrets</a>
            <a class="nav-link" href="/ui/projects/{slug}/members">Members</a>
            <a class="nav-link" href="/ui/projects/{slug}/api-keys">API Keys</a>
            <div class="hint">Role: {role}</div>
        </aside>"#,
        name = escape_html(&project.name),
        base = base,
        slug = escape_html(&project.slug),
        role = project.role.as_str(),
    )
}

fn ui_error_response(err: AppError, ctx: Option<&PageContext>) -> axum::response::Response {
    let (status, message) = (err.status(), err.message().to_string());
    let body = format!(
        r#"<section class="section">
            <div class="panel">
                <h1>Something went wrong</h1>
                <p class="subtle">{}</p>
                <a class="btn" href="/ui/projects">Back to projects</a>
            </div>
        </section>"#,
        escape_html(&message)
    );

    let content = render_page(
        "Error",
        ctx.map(|ctx| (ctx, "")),
        &body,
        None,
        Some(&message),
    );

    (status, Html(content)).into_response()
}

fn ui_login_or_error(err: AppError, ctx: Option<&PageContext>) -> axum::response::Response {
    if err.status() == StatusCode::UNAUTHORIZED {
        return Redirect::to("/ui/login").into_response();
    }
    ui_error_response(err, ctx)
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn role_options(selected: Role) -> String {
    let options = [Role::Owner, Role::Maintainer, Role::Reader, Role::EsoReader];
    options
        .iter()
        .map(|role| {
            let selected_attr = if *role == selected { "selected" } else { "" };
            format!(
                r#"<option value="{value}" {selected}>{value}</option>"#,
                value = role.as_str(),
                selected = selected_attr,
            )
        })
        .collect::<Vec<_>>()
        .join("")
}
