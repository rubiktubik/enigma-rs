use askama::Template;

use crate::shared::layout::BaseContext;

#[derive(Clone, Debug)]
pub struct ApiKeyRowView {
    pub name: String,
    pub scopes: String,
    pub created_at: String,
    pub expires_at: String,
    pub last_used_at: String,
    pub delete_url: String,
    pub delay: usize,
}

#[derive(Template)]
#[template(path = "api_keys/api_keys.html")]
pub struct ApiKeysTemplate {
    pub base: BaseContext,
    pub csrf: String,
    pub create_url: String,
    pub rows: Vec<ApiKeyRowView>,
    pub secrets_read: String,
    pub secrets_write: String,
    pub secrets_admin: String,
    pub eso_read: String,
}

#[derive(Template)]
#[template(path = "api_keys/api_key_created.html")]
pub struct ApiKeyCreatedTemplate {
    pub base: BaseContext,
    pub token: String,
    pub back_url: String,
}
