use axum::{
    Router,
    extract::{Query, State},
    response::{Html, IntoResponse},
};
use axum_extra::extract::CookieJar;

use enigma_core::state::AppState;

use crate::features::projects::views::{ProjectCardView, ProjectsTemplate};
use crate::shared::{
    helpers::{ensure_csrf_cookie, load_page_context, redirect_if_onboarding, ui_error_response, ui_login_or_error},
    layout,
    models::ProjectQuery,
    views::render_template,
};

pub fn router() -> Router<AppState> {
    Router::new().route("/ui/projects", axum::routing::get(projects_page))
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

    let default_env = layout::default_env();
    let projects = ctx
        .projects
        .iter()
        .enumerate()
        .map(|(idx, project)| ProjectCardView {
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
        base: layout::base_context(
            "Projects",
            Some(&ctx),
            query.notice.as_deref(),
            query.error.as_deref(),
            None,
        ),
        projects,
    };

    let body = match render_template(template) {
        Ok(body) => body,
        Err(err) => return ui_error_response(err, Some(&ctx)),
    };

    (jar, Html(body)).into_response()
}
