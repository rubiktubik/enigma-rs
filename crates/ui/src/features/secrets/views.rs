use askama::Template;

use crate::shared::layout::BaseContext;

#[derive(Clone, Debug)]
pub struct EnvOptionView {
    pub name: String,
    pub url: String,
    pub selected: bool,
}

#[derive(Clone, Debug)]
pub struct SecretRowView {
    pub detail_url: String,
    pub path: String,
    pub key: String,
    pub latest_version: i32,
    pub updated_at: String,
    pub delay: usize,
}

#[derive(Clone, Debug)]
pub struct VersionLinkView {
    pub url: String,
    pub version: i32,
    pub created_at: String,
}

#[derive(Clone, Debug)]
pub struct VersionRowView {
    pub url: String,
    pub version: i32,
    pub created_at: String,
    pub actor: String,
}

#[derive(Template)]
#[template(path = "secrets/secrets.html")]
pub struct SecretsTemplate {
    pub base: BaseContext,
    pub new_secret_url: String,
    pub env_options: Vec<EnvOptionView>,
    pub path_value: String,
    pub key_value: String,
    pub rows: Vec<SecretRowView>,
}

#[derive(Template)]
#[template(path = "secrets/secret_new.html")]
pub struct NewSecretTemplate {
    pub base: BaseContext,
    pub csrf: String,
    pub create_url: String,
    pub back_url: String,
}

#[derive(Template)]
#[template(path = "secrets/secret_detail.html")]
pub struct SecretDetailTemplate {
    pub base: BaseContext,
    pub project: String,
    pub env: String,
    pub path: String,
    pub key: String,
    pub version: i32,
    pub created_at: String,
    pub value: String,
    pub versions: Vec<VersionLinkView>,
    pub csrf: String,
    pub back_url: String,
    pub action_url: String,
}

#[derive(Template)]
#[template(path = "secrets/secret_versions.html")]
pub struct SecretVersionsTemplate {
    pub base: BaseContext,
    pub project: String,
    pub env: String,
    pub path: String,
    pub key: String,
    pub back_url: String,
    pub rows: Vec<VersionRowView>,
}

#[derive(Template)]
#[template(path = "secrets/secret_version_detail.html")]
pub struct SecretVersionDetailTemplate {
    pub base: BaseContext,
    pub project: String,
    pub env: String,
    pub path: String,
    pub key: String,
    pub version: i32,
    pub created_at: String,
    pub value: String,
    pub back_url: String,
}
