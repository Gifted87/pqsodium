use thiserror::Error;

/// Opaque error type designed to prevent cryptographic oracle leaks.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid key or input encoding")]
    InvalidInput,

    #[error("unsupported envelope version: {0}")]
    UnsupportedVersion(u8),

    #[error("unsupported cryptographic suite: {0}")]
    UnsupportedSuite(u8),

    #[error("decryption or signature verification failed")]
    AuthenticationFailed,

    #[error("matching key not found in keyring")]
    KeyNotFound,

    #[error("cryptographic operation failed")]
    InternalError,
}

pub type Result<T> = core::result::Result<T, CryptoError>;
