use thiserror::Error;

/// The texts do not say what kind of error it is, apart from that of a link, because whoever shows
/// them has a prefix for it already, such as `invalid request: `.
#[derive(Debug, Error)]
pub enum SsconvError {
    #[error("{0}")]
    InvalidSubscription(String),

    /// Only from `parse_proxy_link`; a list of links leaves out the bad ones
    #[error("invalid proxy link: {0}")]
    InvalidProxyLink(String),

    #[error("{0}")]
    InvalidRule(String),

    #[error("{0}")]
    Generator(String),

    #[error("{0}")]
    InvalidRequest(String),

    #[error("{0}")]
    Encoding(String),
}

pub type Result<T> = std::result::Result<T, SsconvError>;

/// Text from the request for an error message. A URL pasted in the wrong place may contain a token.
pub(crate) fn quoted(text: &str) -> String {
    if text.contains("://") {
        "<a URL>".into()
    } else {
        format!("'{text}'")
    }
}
