use askama::Template;

use crate::shared::layout::{BaseContext, RoleOptionView};

#[derive(Clone, Debug)]
pub struct MemberRowView {
    pub email: String,
    pub update_url: String,
    pub remove_url: String,
    pub role_options: Vec<RoleOptionView>,
    pub delay: usize,
}

#[derive(Template)]
#[template(path = "members/members.html")]
pub struct MembersTemplate {
    pub base: BaseContext,
    pub csrf: String,
    pub add_url: String,
    pub add_role_options: Vec<RoleOptionView>,
    pub rows: Vec<MemberRowView>,
}
