use askama::Template;

use crate::shared::layout::BaseContext;

#[derive(Template)]
#[template(path = "auth/login.html")]
pub struct LoginTemplate {
    pub base: BaseContext,
    pub csrf: String,
}
