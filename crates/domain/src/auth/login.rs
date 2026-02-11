use async_trait::async_trait;
use thiserror::Error;
use uuid::Uuid;

use crate::auth::PasswordHasher;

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

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::{
        LoginCommand, LoginError, LoginService, SessionRepository, UserCredentials,
        UserCredentialsRepository,
    };
    use crate::auth::{PasswordHashError, PasswordHasher};
    use async_trait::async_trait;
    use uuid::Uuid;

    struct FakeHasher {
        expected_password: &'static str,
    }

    impl PasswordHasher for FakeHasher {
        fn hash_password(&self, _password: &str) -> Result<String, PasswordHashError> {
            Ok("ignored".to_string())
        }

        fn verify_password(&self, password: &str, hash: &str) -> bool {
            password == self.expected_password && hash == "valid-hash"
        }
    }

    struct FakeUsers {
        result: Result<Option<UserCredentials>, LoginError>,
    }

    #[async_trait]
    impl UserCredentialsRepository for FakeUsers {
        async fn find_by_email(&self, _email: &str) -> Result<Option<UserCredentials>, LoginError> {
            self.result.clone()
        }
    }

    struct FakeSessions {
        created_for: Mutex<Vec<Uuid>>,
        result: Result<Uuid, LoginError>,
    }

    #[async_trait]
    impl SessionRepository for FakeSessions {
        async fn create_session(&self, user_id: Uuid, _ttl_days: i64) -> Result<Uuid, LoginError> {
            self.created_for.lock().unwrap().push(user_id);
            self.result
        }
    }

    #[tokio::test]
    async fn login_succeeds_with_valid_credentials() {
        let user_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let users = FakeUsers {
            result: Ok(Some(UserCredentials {
                id: user_id,
                password_hash: "valid-hash".to_string(),
                disabled: false,
            })),
        };
        let sessions = FakeSessions {
            created_for: Mutex::new(Vec::new()),
            result: Ok(session_id),
        };
        let hasher = FakeHasher {
            expected_password: "correct-password",
        };

        let service = LoginService::new(&users, &sessions, &hasher, 7);
        let result = service
            .execute(&LoginCommand {
                email: "dev@example.com".to_string(),
                password: "correct-password".to_string(),
            })
            .await
            .unwrap();

        assert_eq!(result.user_id, user_id);
        assert_eq!(result.session_id, session_id);
        assert_eq!(sessions.created_for.lock().unwrap().as_slice(), &[user_id]);
    }

    #[tokio::test]
    async fn login_fails_for_unknown_user() {
        let users = FakeUsers { result: Ok(None) };
        let sessions = FakeSessions {
            created_for: Mutex::new(Vec::new()),
            result: Ok(Uuid::new_v4()),
        };
        let hasher = FakeHasher {
            expected_password: "irrelevant",
        };
        let service = LoginService::new(&users, &sessions, &hasher, 7);

        let err = service
            .execute(&LoginCommand {
                email: "unknown@example.com".to_string(),
                password: "secret".to_string(),
            })
            .await
            .unwrap_err();

        assert_eq!(err, LoginError::InvalidCredentials);
        assert!(sessions.created_for.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn login_fails_for_disabled_account() {
        let users = FakeUsers {
            result: Ok(Some(UserCredentials {
                id: Uuid::new_v4(),
                password_hash: "valid-hash".to_string(),
                disabled: true,
            })),
        };
        let sessions = FakeSessions {
            created_for: Mutex::new(Vec::new()),
            result: Ok(Uuid::new_v4()),
        };
        let hasher = FakeHasher {
            expected_password: "correct-password",
        };
        let service = LoginService::new(&users, &sessions, &hasher, 7);

        let err = service
            .execute(&LoginCommand {
                email: "disabled@example.com".to_string(),
                password: "correct-password".to_string(),
            })
            .await
            .unwrap_err();

        assert_eq!(err, LoginError::AccountDisabled);
        assert!(sessions.created_for.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn login_fails_for_wrong_password() {
        let users = FakeUsers {
            result: Ok(Some(UserCredentials {
                id: Uuid::new_v4(),
                password_hash: "valid-hash".to_string(),
                disabled: false,
            })),
        };
        let sessions = FakeSessions {
            created_for: Mutex::new(Vec::new()),
            result: Ok(Uuid::new_v4()),
        };
        let hasher = FakeHasher {
            expected_password: "correct-password",
        };
        let service = LoginService::new(&users, &sessions, &hasher, 7);

        let err = service
            .execute(&LoginCommand {
                email: "dev@example.com".to_string(),
                password: "wrong".to_string(),
            })
            .await
            .unwrap_err();

        assert_eq!(err, LoginError::InvalidCredentials);
        assert!(sessions.created_for.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn login_propagates_repository_failures() {
        let user_id = Uuid::new_v4();
        let users = FakeUsers {
            result: Ok(Some(UserCredentials {
                id: user_id,
                password_hash: "valid-hash".to_string(),
                disabled: false,
            })),
        };
        let sessions = FakeSessions {
            created_for: Mutex::new(Vec::new()),
            result: Err(LoginError::SessionRepository),
        };
        let hasher = FakeHasher {
            expected_password: "correct-password",
        };
        let service = LoginService::new(&users, &sessions, &hasher, 7);

        let err = service
            .execute(&LoginCommand {
                email: "dev@example.com".to_string(),
                password: "correct-password".to_string(),
            })
            .await
            .unwrap_err();

        assert_eq!(err, LoginError::SessionRepository);
        assert_eq!(sessions.created_for.lock().unwrap().as_slice(), &[user_id]);
    }
}
