use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
};

use crate::domain::{PasswordHashError, PasswordHasher as DomainPasswordHasher};

#[derive(Debug, Clone, Copy, Default)]
pub struct Argon2PasswordHasherAdapter;

impl DomainPasswordHasher for Argon2PasswordHasherAdapter {
    fn hash_password(&self, password: &str) -> Result<String, PasswordHashError> {
        let salt = SaltString::generate(&mut rand::rngs::OsRng);
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|_| PasswordHashError::HashingFailed)?;
        Ok(hash.to_string())
    }

    fn verify_password(&self, password: &str, hash: &str) -> bool {
        let parsed = PasswordHash::new(hash);
        let Ok(parsed) = parsed else {
            return false;
        };

        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    }
}
