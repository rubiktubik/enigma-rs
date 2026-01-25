use serde::Deserialize;
use serde::de::{self, Deserializer, SeqAccess, Visitor};
use std::fmt;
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
    #[serde(default, deserialize_with = "deserialize_scopes")]
    pub scopes: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_optional_string")]
    pub expires_at: Option<String>,
    pub csrf_token: String,
}

fn deserialize_scopes<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct ScopesVisitor;

    impl<'de> Visitor<'de> for ScopesVisitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a string or a sequence of strings")
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(vec![value.to_string()])
        }

        fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(vec![value])
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut values = Vec::new();
            while let Some(value) = seq.next_element::<String>()? {
                values.push(value);
            }
            Ok(values)
        }
    }

    deserializer.deserialize_any(ScopesVisitor)
}

fn deserialize_optional_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(value.and_then(|value| {
        if value.trim().is_empty() {
            None
        } else {
            Some(value)
        }
    }))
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
