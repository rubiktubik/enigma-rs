use enigma_core::rbac::Role;
use enigma_core::secrets as core_secrets;

use crate::shared::models::{PageContext, ProjectSummary};

const STYLE: &str = include_str!("../../assets/ui.css");
const SCRIPT: &str = include_str!("../../assets/ui.js");

#[derive(Clone, Debug)]
pub struct BaseContext {
    pub title: String,
    pub has_notice: bool,
    pub notice: String,
    pub has_error: bool,
    pub error: String,
    pub active_nav: Option<ActiveNav>,
    pub layout: LayoutContext,
    pub style: &'static str,
    pub script: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ActiveNav {
    Secrets,
    Members,
    ApiKeys,
    Admin,
}

#[derive(Clone, Debug, Default)]
pub struct LayoutContext {
    pub has_user: bool,
    pub user_email: String,
    pub is_admin: bool,
    pub has_projects: bool,
    pub projects: Vec<ProjectOptionView>,
    pub has_active_project: bool,
    pub active_project: ActiveProjectView,
}

#[derive(Clone, Debug, Default)]
pub struct ActiveProjectView {
    pub name: String,
    pub role: String,
    pub secrets_url: String,
    pub members_url: String,
    pub api_keys_url: String,
}

#[derive(Clone, Debug)]
pub struct ProjectOptionView {
    pub name: String,
    pub url: String,
    pub is_active: bool,
}

#[derive(Clone, Debug)]
pub struct RoleOptionView {
    pub value: String,
    pub label: String,
    pub selected: bool,
}

pub fn base_context(
    title: impl Into<String>,
    ctx: Option<&PageContext>,
    notice: Option<&str>,
    error: Option<&str>,
    active_nav: Option<ActiveNav>,
) -> BaseContext {
    let title = title.into();
    let (has_notice, notice) = match notice {
        Some(value) => (true, value.to_string()),
        None => (false, String::new()),
    };
    let (has_error, error) = match error {
        Some(value) => (true, value.to_string()),
        None => (false, String::new()),
    };

    BaseContext {
        title,
        has_notice,
        notice,
        has_error,
        error,
        active_nav,
        layout: build_layout(ctx),
        style: STYLE,
        script: SCRIPT,
    }
}

pub fn default_env() -> String {
    core_secrets::default_envs()
        .get(0)
        .cloned()
        .unwrap_or_else(|| "dev".to_string())
}

fn build_layout(ctx: Option<&PageContext>) -> LayoutContext {
    let Some(ctx) = ctx else {
        return LayoutContext::default();
    };

    let default_env = default_env();
    let projects = ctx
        .projects
        .iter()
        .map(|project| project_option_view(project, ctx.active_project.as_ref(), &default_env))
        .collect::<Vec<_>>();

    let (has_active_project, active_project) = match ctx.active_project.as_ref() {
        Some(project) => (true, active_project_view(project, &default_env)),
        None => (false, ActiveProjectView::default()),
    };

    LayoutContext {
        has_user: true,
        user_email: ctx.user.email.clone(),
        is_admin: ctx.user.is_admin,
        has_projects: !projects.is_empty(),
        projects,
        has_active_project,
        active_project,
    }
}

fn active_project_view(project: &ProjectSummary, default_env: &str) -> ActiveProjectView {
    let secrets_url = format!("/ui/projects/{}/envs/{}/secrets", project.slug, default_env);
    ActiveProjectView {
        name: project.name.clone(),
        role: project.role.as_str().to_string(),
        secrets_url,
        members_url: format!("/ui/projects/{}/members", project.slug),
        api_keys_url: format!("/ui/projects/{}/api-keys", project.slug),
    }
}

fn project_option_view(
    project: &ProjectSummary,
    active: Option<&ProjectSummary>,
    default_env: &str,
) -> ProjectOptionView {
    let is_active = active
        .map(|active| active.slug == project.slug)
        .unwrap_or(false);
    let url = format!("/ui/projects/{}/envs/{}/secrets", project.slug, default_env);
    ProjectOptionView {
        name: project.name.clone(),
        url,
        is_active,
    }
}

pub fn role_options(selected: Option<Role>) -> Vec<RoleOptionView> {
    let options = [Role::Owner, Role::Maintainer, Role::Reader, Role::EsoReader];
    options
        .iter()
        .map(|role| RoleOptionView {
            value: role.as_str().to_string(),
            label: role.as_str().to_string(),
            selected: selected == Some(*role),
        })
        .collect()
}
