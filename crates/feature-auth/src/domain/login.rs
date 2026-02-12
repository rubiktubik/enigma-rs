use async_trait::async_trait;
use thiserror::Error;
use uuid::Uuid;

use crate::domain::PasswordHasher;

#[derive(Debug, Clone)]
pub struct LoginCommand {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginResult {
    pub user_id: Uuid,
    pub session_id: Uuid,
}

#[derive(Debug, Clone)]
pub struct UserCredentials {
    pub id: Uuid,
    pub password_hash: String,
    pub disabled: bool,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum LoginError {
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("account disabled")]
    AccountDisabled,
    #[error("failed to load user credentials")]
    UserRepository,
    #[error("failed to create session")]
    SessionRepository,
}

#[async_trait]
pub trait UserCredentialsRepository: Send + Sync {
    async fn find_by_email(&self, email: &str) -> Result<Option<UserCredentials>, LoginError>;
}

#[async_trait]
pub trait SessionRepository: Send + Sync {
    async fn create_session(&self, user_id: Uuid, ttl_days: i64) -> Result<Uuid, LoginError>;
}

pub struct LoginService<'a> {
    users: &'a dyn UserCredentialsRepository,
    sessions: &'a dyn SessionRepository,
    hasher: &'a dyn PasswordHasher,
    session_ttl_days: i64,
}

impl<'a> LoginService<'a> {
    pub fn new(
        users: &'a dyn UserCredentialsRepository,
        sessions: &'a dyn SessionRepository,
        hasher: &'a dyn PasswordHasher,
        session_ttl_days: i64,
    ) -> Self {
        Self {
            users,
            sessions,
            hasher,
            session_ttl_days,
        }
    }

    pub async fn execute(&self, command: &LoginCommand) -> Result<LoginResult, LoginError> {
        let maybe_user = self.users.find_by_email(&command.email).await?;
        let user = maybe_user.ok_or(LoginError::InvalidCredentials)?;

        if user.disabled {
            return Err(LoginError::AccountDisabled);
        }

        if !self
            .hasher
            .verify_password(&command.password, &user.password_hash)
        {
            return Err(LoginError::InvalidCredentials);
        }

        let session_id = self
            .sessions
            .create_session(user.id, self.session_ttl_days)
            .await?;

        Ok(LoginResult {
            user_id: user.id,
            session_id,
        })
    }
}
