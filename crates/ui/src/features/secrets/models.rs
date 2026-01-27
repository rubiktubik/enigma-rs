use serde::Deserialize;

pub use crate::shared::models::{CreateSecretForm, SecretFilter};

#[derive(Debug, Deserialize)]
pub struct SecretPageQuery {
    pub path: Option<String>,
    pub key: Option<String>,
    pub notice: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SecretActionForm {
    pub action: String,
    pub value: Option<String>,
    pub csrf_token: String,
}
