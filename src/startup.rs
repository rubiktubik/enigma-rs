use std::{env, io};

use base64::Engine;
use rand::RngCore;
use sqlx::Row;
use tracing::{info, warn};
use tracing_subscriber::{EnvFilter, fmt};

use enigma_core::auth::hash_password;

pub fn init_tracing(log_level: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level));
    fmt().with_env_filter(filter).with_target(false).init();
}

pub async fn run_migrations(pool: &sqlx::PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    sqlx::migrate!().run(pool).await
}

pub async fn bootstrap_admin(pool: &sqlx::PgPool) -> Result<(), io::Error> {
    let admin_email = env::var("ADMIN_EMAIL").ok();

    let row = sqlx::query("SELECT COUNT(*) as count FROM users WHERE is_admin = true")
        .fetch_one(pool)
        .await
        .map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()))?;
    let count: i64 = row
        .try_get("count")
        .map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()))?;
    if count > 0 {
        let Some(admin_email) = admin_email else {
            warn!("ADMIN_EMAIL not set; skipping admin password reset");
            return Ok(());
        };

        let row = sqlx::query(
            "SELECT id, email FROM users \
             WHERE is_admin = true AND must_change_password = true AND email = $1",
        )
        .bind(&admin_email)
        .fetch_optional(pool)
        .await
        .map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()))?;

        let Some(row) = row else {
            return Ok(());
        };

        let user_id: uuid::Uuid = row
            .try_get("id")
            .map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()))?;
        let email: String = row
            .try_get("email")
            .map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()))?;

        let mut bytes = [0u8; 18];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let password = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let password_hash = hash_password(&password)
            .map_err(|err| io::Error::new(io::ErrorKind::Other, err.message().to_string()))?;

        sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
            .bind(password_hash)
            .bind(user_id)
            .execute(pool)
            .await
            .map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()))?;

        info!(
            "admin password reset; email: {}; temporary password: {}",
            email, password
        );

        return Ok(());
    }

    let Some(admin_email) = admin_email else {
        warn!("ADMIN_EMAIL not set; skipping admin bootstrap");
        return Ok(());
    };

    let mut bytes = [0u8; 18];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let password = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let password_hash = hash_password(&password)
        .map_err(|err| io::Error::new(io::ErrorKind::Other, err.message().to_string()))?;

    sqlx::query(
        "INSERT INTO users (id, email, password_hash, created_at, is_admin, must_change_password) \
         VALUES (gen_random_uuid(), $1, $2, now(), true, true)",
    )
    .bind(admin_email)
    .bind(password_hash)
    .execute(pool)
    .await
    .map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()))?;

    info!("bootstrap admin created; temporary password: {}", password);
    Ok(())
}
