use serde::Deserialize;
use uuid::Uuid;

use enigma_core::rbac::Role;

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub email: String,
    pub password: String,
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct ProjectQuery {
    pub notice: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SecretFilter {
    pub path: Option<String>,
    pub key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SecretPageQuery {
    pub path: Option<String>,
    pub key: Option<String>,
    pub notice: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateSecretForm {
    pub path: String,
    pub key: String,
    pub value: String,
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct SecretActionForm {
    pub action: String,
    pub value: Option<String>,
    pub csrf_token: String,
}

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

#[derive(Debug, Deserialize)]
pub struct ApiKeyCreateForm {
    pub name: String,
    pub scopes: Option<Vec<String>>,
    pub expires_at: Option<String>,
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct PasswordChangeForm {
    pub password: String,
    pub password_confirm: String,
    pub csrf_token: String,
}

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

#[derive(Debug, Deserialize)]
pub struct DeleteForm {
    pub csrf_token: String,
}

#[derive(Clone, Debug)]
pub struct UserContext {
    pub id: Uuid,
    pub email: String,
    pub is_admin: bool,
    pub must_change_password: bool,
}

#[derive(Clone, Debug)]
pub struct ProjectSummary {
    pub slug: String,
    pub name: String,
    pub role: Role,
}

#[derive(Debug)]
pub struct SecretListRow {
    pub path: String,
    pub key: String,
    pub latest_version: i32,
    pub updated_at: String,
}

#[derive(Debug)]
pub struct SecretDetail {
    pub value: String,
    pub version: i32,
    pub created_at: String,
}

#[derive(Debug)]
pub struct SecretVersionRow {
    pub version: i32,
    pub created_at: String,
    pub created_by: Option<Uuid>,
}

#[derive(Debug)]
pub struct MemberRow {
    pub user_id: Uuid,
    pub email: String,
    pub role: Role,
}

#[derive(Debug)]
pub struct ApiKeyRow {
    pub id: Uuid,
    pub name: String,
    pub scopes: Vec<String>,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
}

#[derive(Debug)]
pub struct PageContext {
    pub user: UserContext,
    pub projects: Vec<ProjectSummary>,
    pub active_project: Option<ProjectSummary>,
}
