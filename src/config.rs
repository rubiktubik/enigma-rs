use std::{env, net::SocketAddr};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing env var {0}")]
    Missing(&'static str),
    #[error("invalid HTTP_BIND value: {0}")]
    InvalidBind(String),
}

#[derive(Debug, Clone)]
pub struct Config {
    pub http_bind: SocketAddr,
    pub database_url: String,
    pub log_level: String,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let database_url = env::var("DATABASE_URL").ok();
        let http_bind = env::var("HTTP_BIND").ok();
        let http_bind_addr = env::var("HTTP_BIND_ADDR").ok();
        let log_level = env::var("LOG_LEVEL").ok();

        Self::from_parts(database_url, http_bind, http_bind_addr, log_level)
    }

    fn from_parts(
        database_url: Option<String>,
        http_bind: Option<String>,
        http_bind_addr: Option<String>,
        log_level: Option<String>,
    ) -> Result<Self, ConfigError> {
        let database_url = database_url.ok_or(ConfigError::Missing("DATABASE_URL"))?;

        let http_bind_raw = http_bind
            .or(http_bind_addr)
            .unwrap_or_else(|| "0.0.0.0:8080".to_string());
        let http_bind = http_bind_raw
            .parse()
            .map_err(|_| ConfigError::InvalidBind(http_bind_raw))?;

        let log_level = log_level.unwrap_or_else(|| "info".to_string());

        Ok(Self {
            http_bind,
            database_url,
            log_level,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_requires_database_url() {
        let err = Config::from_parts(None, None, None, None).unwrap_err();
        assert!(matches!(err, ConfigError::Missing("DATABASE_URL")));
    }

    #[test]
    fn config_prefers_http_bind_then_http_bind_addr() {
        let config = Config::from_parts(
            Some("postgres://example".to_string()),
            Some("127.0.0.1:9999".to_string()),
            Some("127.0.0.1:7777".to_string()),
            None,
        )
        .unwrap();
        assert_eq!(config.http_bind, "127.0.0.1:9999".parse().unwrap());
    }

    #[test]
    fn config_uses_http_bind_addr_when_http_bind_missing() {
        let config = Config::from_parts(
            Some("postgres://example".to_string()),
            None,
            Some("127.0.0.1:5555".to_string()),
            None,
        )
        .unwrap();
        assert_eq!(config.http_bind, "127.0.0.1:5555".parse().unwrap());
    }
}
