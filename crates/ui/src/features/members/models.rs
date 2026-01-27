use serde::Deserialize;

pub use crate::shared::models::DeleteForm;

#[derive(Debug, Deserialize)]
pub struct MemberAddForm {
    pub email: String,
    pub role: String,
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct MemberRoleForm {
    pub role: String,
    pub csrf_token: String,
}
