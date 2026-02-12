use sqlx::PgPool;
use uuid::Uuid;

use enigma_core::error::AppError;

use crate::{
    adapters::{
        crypto::Argon2PasswordHasherAdapter,
        db::{SqlxSessionRepository, SqlxUserCredentialsRepository},
    },
    domain::{LoginCommand, LoginError, LoginService},
};

pub const SESSION_COOKIE: &str = "sid";
const SESSION_TTL_DAYS: i64 = 7;

#[derive(Debug)]
pub struct LoginSession {
    pub user_id: Uuid,
    pub cookie: cookie::Cookie<'static>,
}

pub async fn login_user(
    pool: &PgPool,
    email: &str,
    password: &str,
) -> Result<LoginSession, AppError> {
    let users = SqlxUserCredentialsRepository { pool };
    let sessions = SqlxSessionRepository { pool };
    let hasher = Argon2PasswordHasherAdapter;
    let service = LoginService::new(&users, &sessions, &hasher, SESSION_TTL_DAYS);

    let result = service
        .execute(&LoginCommand {
            email: email.to_string(),
            password: password.to_string(),
        })
        .await
        .map_err(map_login_error)?;

    Ok(LoginSession {
        user_id: result.user_id,
        cookie: build_session_cookie(result.session_id),
    })
}

pub fn build_session_cookie(session_id: Uuid) -> cookie::Cookie<'static> {
    let mut cookie = cookie::Cookie::new(SESSION_COOKIE, session_id.to_string());
    cookie.set_http_only(true);
    cookie.set_same_site(cookie::SameSite::Lax);
    cookie.set_path("/");
    cookie
}

fn map_login_error(err: LoginError) -> AppError {
    match err {
        LoginError::InvalidCredentials => AppError::unauthorized("invalid credentials"),
        LoginError::AccountDisabled => AppError::forbidden("account disabled"),
        LoginError::UserRepository => AppError::internal("failed to query user"),
        LoginError::SessionRepository => AppError::internal("failed to create session"),
    }
}
