use thiserror::Error;

#[derive(Debug, Error)]
pub enum SsconvError {
    #[error("parse error: {0}")]
    Parse(String),

    #[error("invalid subscription format: {0}")]
    InvalidSubscription(String),

    #[error("invalid proxy link: {0}")]
    InvalidProxyLink(String),

    #[error("invalid rule format: {0}")]
    InvalidRule(String),

    #[error("generator error: {0}")]
    Generator(String),

    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("encoding error: {0}")]
    Encoding(String),

    #[error("rule fetch failed: {source_name} — {reason}")]
    RuleFetchFailed {
        source_name: String,
        reason: String,
    },

    #[error("rule cache miss with no fallback: {0}")]
    RuleCacheMiss(String),
}

pub type Result<T> = std::result::Result<T, SsconvError>;
