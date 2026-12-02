use rbao_crypto::CryptoError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Vault is sealed")]
    Sealed,
    #[error("Vault is not initialized")]
    NotInitialized,
    #[error("Vault is already initialized")]
    AlreadyInitialized,
    #[error("permission denied")]
    PermissionDenied,
    #[error("missing or invalid client token")]
    Unauthenticated,
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    TooManyRequests(String),
    #[error("unseal failed, invalid key")]
    InvalidKey,
    #[error("audit device failure; request refused")]
    AuditFailed,
    #[error("storage error")]
    Storage(String),
    #[error("internal error")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn status(&self) -> u16 {
        match self {
            Error::Sealed | Error::NotInitialized => 503,
            Error::AlreadyInitialized | Error::BadRequest(_) | Error::Conflict(_) | Error::InvalidKey => 400,
            Error::PermissionDenied | Error::Unauthenticated => 403,
            Error::NotFound(_) => 404,
            Error::TooManyRequests(_) => 429,
            Error::AuditFailed | Error::Storage(_) | Error::Internal(_) => 500,
        }
    }
    /// Detail for server logs only; never sent to clients.
    pub fn log_detail(&self) -> Option<&str> {
        match self {
            Error::Storage(s) | Error::Internal(s) => Some(s),
            _ => None,
        }
    }
}

impl From<CryptoError> for Error {
    fn from(e: CryptoError) -> Self {
        Error::Internal(format!("crypto: {e}"))
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Internal(format!("json: {e}"))
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Storage(e.to_string())
    }
}

pub fn bad<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::BadRequest(msg.into()))
}
