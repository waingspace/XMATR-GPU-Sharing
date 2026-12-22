use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

/// Errors shared by the wire protocol, node identity, and mTLS cert utilities.
/// Control-plane and node crates map these into their own richer error enums.
#[derive(Debug, Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls: {0}")]
    Tls(String),
    #[error("serde: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("protocol: {0}")]
    Protocol(String),
}

impl From<rustls::Error> for Error {
    fn from(value: rustls::Error) -> Self {
        Error::Tls(value.to_string())
    }
}
