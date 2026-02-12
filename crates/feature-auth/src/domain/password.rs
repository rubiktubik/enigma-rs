use thiserror::Error;

#[derive(Debug, Error)]
pub enum PasswordHashError {
    #[error("failed to hash password")]
    HashingFailed,
}

pub trait PasswordHasher: Send + Sync {
    fn hash_password(&self, password: &str) -> Result<String, PasswordHashError>;
    fn verify_password(&self, password: &str, hash: &str) -> bool;
}
