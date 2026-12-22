use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls: {0}")]
    Tls(String),
    #[error("serde: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("redis: {0}")]
    Redis(String),
    #[error("db: {0}")]
    Db(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("config: {0}")]
    Config(String),
    #[error("not found: {0}")]
    NotFound(String),
}

impl From<rustls::Error> for Error {
    fn from(value: rustls::Error) -> Self {
        Error::Tls(value.to_string())
    }
}

/// Map shared protocol/identity/cert errors into the control-plane error enum
/// so `?` works on functions from `xmatr-protocol`.
impl From<xmatr_protocol::error::Error> for Error {
    fn from(value: xmatr_protocol::error::Error) -> Self {
        match value {
            xmatr_protocol::error::Error::Protocol(s) => Error::Protocol(s),
            xmatr_protocol::error::Error::Tls(s) => Error::Tls(s),
            xmatr_protocol::error::Error::Serde(s) => Error::Serde(s),
            xmatr_protocol::error::Error::Io(s) => Error::Io(s),
        }
    }
}
