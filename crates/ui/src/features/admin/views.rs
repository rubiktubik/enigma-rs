use askama::Template;

use crate::shared::layout::{BaseContext, RoleOptionView};

#[derive(Clone, Debug)]
pub struct AdminUserOptionView {
    pub email: String,
}

#[derive(Clone, Debug)]
pub struct AdminProjectOptionView {
    pub slug: String,
    pub name: String,
}

#[derive(Template)]
#[template(path = "admin/admin.html")]
pub struct AdminTemplate {
    pub base: BaseContext,
    pub csrf: String,
    pub users: Vec<AdminUserOptionView>,
    pub projects: Vec<AdminProjectOptionView>,
    pub role_options: Vec<RoleOptionView>,
}
