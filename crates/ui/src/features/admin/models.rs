use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct AdminUserCreateForm {
    pub email: String,
    pub temp_password: String,
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct AdminProjectCreateForm {
    pub slug: String,
    pub name: String,
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct AdminMemberAddForm {
    pub project: String,
    pub email: String,
    pub role: String,
    pub csrf_token: String,
}
