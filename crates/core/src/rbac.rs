use std::str::FromStr;

use axum::{
    body::Body, extract::FromRequestParts, http::Request, middleware::Next, response::Response,
};

use crate::{auth::ApiKeyAuth, error::AppError, state::AppState};

pub const SCOPE_SECRETS_READ: &str = "secrets:read";
pub const SCOPE_SECRETS_WRITE: &str = "secrets:write";
pub const SCOPE_SECRETS_ADMIN: &str = "secrets:admin";
pub const SCOPE_ESO_READ: &str = "eso:read";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Owner,
    Maintainer,
    Reader,
    EsoReader,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Owner => "owner",
            Role::Maintainer => "maintainer",
            Role::Reader => "reader",
            Role::EsoReader => "eso_reader",
        }
    }
}

impl FromStr for Role {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "admin" => Ok(Role::Admin),
            "owner" => Ok(Role::Owner),
            "maintainer" => Ok(Role::Maintainer),
            "reader" => Ok(Role::Reader),
            "eso_reader" => Ok(Role::EsoReader),
            _ => Err(()),
        }
    }
}

pub fn ensure_scope(auth: &ApiKeyAuth, scope: &str) -> Result<(), AppError> {
    if auth.has_scope(scope) {
        Ok(())
    } else {
        Err(AppError::forbidden(format!("missing scope: {scope}")))
    }
}

pub async fn require_api_key_scope(
    state: AppState,
    req: Request<Body>,
    next: Next,
    scope: &'static str,
) -> Result<Response, AppError> {
    let (mut parts, body) = req.into_parts();
    let auth = ApiKeyAuth::from_request_parts(&mut parts, &state).await?;
    ensure_scope(&auth, scope)?;
    let req = Request::from_parts(parts, body);
    Ok(next.run(req).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;
    use uuid::Uuid;

    #[test]
    fn role_parsing_and_display() {
        let role = Role::from_str("owner").unwrap();
        assert_eq!(role, Role::Owner);
        assert_eq!(role.as_str(), "owner");
        let role = Role::from_str("admin").unwrap();
        assert_eq!(role, Role::Admin);
        assert_eq!(role.as_str(), "admin");
        assert!(Role::from_str("unknown").is_err());
    }

    #[test]
    fn ensure_scope_rejects_missing_scope() {
        let auth = ApiKeyAuth {
            id: Uuid::new_v4(),
            project_id: Uuid::new_v4(),
            scopes: vec![SCOPE_SECRETS_READ.to_string()],
        };
        assert!(ensure_scope(&auth, SCOPE_SECRETS_READ).is_ok());
        let err = ensure_scope(&auth, SCOPE_SECRETS_WRITE).unwrap_err();
        assert_eq!(
            err.into_response().status(),
            axum::http::StatusCode::FORBIDDEN
        );
    }
}
