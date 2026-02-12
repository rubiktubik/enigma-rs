use async_trait::async_trait;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::domain::{LoginError, SessionRepository, UserCredentials, UserCredentialsRepository};

pub struct SqlxUserCredentialsRepository<'a> {
    pub pool: &'a PgPool,
}

#[async_trait]
impl UserCredentialsRepository for SqlxUserCredentialsRepository<'_> {
    async fn find_by_email(&self, email: &str) -> Result<Option<UserCredentials>, LoginError> {
        let row = sqlx::query(
            "SELECT id, password_hash, disabled_at IS NOT NULL AS disabled \
             FROM users WHERE email = $1",
        )
        .bind(email)
        .fetch_optional(self.pool)
        .await
        .map_err(|_| LoginError::UserRepository)?;

        row.map(|row| {
            let id = row.try_get("id").map_err(|_| LoginError::UserRepository)?;
            let password_hash = row
                .try_get("password_hash")
                .map_err(|_| LoginError::UserRepository)?;
            let disabled = row
                .try_get("disabled")
                .map_err(|_| LoginError::UserRepository)?;
            Ok(UserCredentials {
                id,
                password_hash,
                disabled,
            })
        })
        .transpose()
    }
}

pub struct SqlxSessionRepository<'a> {
    pub pool: &'a PgPool,
}

#[async_trait]
impl SessionRepository for SqlxSessionRepository<'_> {
    async fn create_session(&self, user_id: Uuid, ttl_days: i64) -> Result<Uuid, LoginError> {
        let session_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO sessions (id, user_id, expires_at) \
             VALUES ($1, $2, now() + ($3 || ' days')::interval)",
        )
        .bind(session_id)
        .bind(user_id)
        .bind(ttl_days)
        .execute(self.pool)
        .await
        .map_err(|_| LoginError::SessionRepository)?;

        Ok(session_id)
    }
}
