use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct PasswordChangeForm {
    pub password: String,
    pub password_confirm: String,
    pub csrf_token: String,
}
