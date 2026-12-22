use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls: {0}")]
    Tls(String),
    #[error("config: {0}")]
    Config(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("identity: {0}")]
    Identity(String),
    #[error("policy: {0}")]
    Policy(String),
}

impl From<xmatr_protocol::error::Error> for Error {
    fn from(value: xmatr_protocol::error::Error) -> Self {
        match value {
            xmatr_protocol::error::Error::Protocol(s) => Error::Protocol(s),
            xmatr_protocol::error::Error::Tls(s) => Error::Tls(s),
            xmatr_protocol::error::Error::Serde(s) => Error::Protocol(s.to_string()),
            xmatr_protocol::error::Error::Io(s) => Error::Io(s),
        }
    }
}

impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Error::Protocol(value.to_string())
    }
}
