use askama::Template;

use crate::shared::layout::BaseContext;

#[derive(Clone, Debug)]
pub struct ProjectCardView {
    pub url: String,
    pub name: String,
    pub slug: String,
    pub role: String,
    pub delay: usize,
}

#[derive(Template)]
#[template(path = "projects/projects.html")]
pub struct ProjectsTemplate {
    pub base: BaseContext,
    pub projects: Vec<ProjectCardView>,
}
