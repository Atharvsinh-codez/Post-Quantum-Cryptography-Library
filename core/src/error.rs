//! Error type shared by every pqckit binding.
//!
//! Error messages never contain key material, plaintext, or shared secrets.

use std::fmt;

/// Result alias used across the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Everything that can go wrong inside pqckit.
#[derive(Debug)]
pub enum Error {
    /// The algorithm name or identifier is not supported.
    UnsupportedAlgorithm(String),
    /// A key could not be parsed or failed validation.
    InvalidKey(&'static str),
    /// A key was used for the wrong purpose (for example a signing key given to `encrypt`).
    WrongKeyType {
        /// What the operation needs.
        expected: &'static str,
        /// What was supplied.
        found: &'static str,
    },
    /// The ciphertext is malformed or truncated.
    InvalidCiphertext(&'static str),
    /// The key or ciphertext was written by a format version this build does not understand.
    UnsupportedVersion(u8),
    /// Authentication failed: wrong key, wrong context, or modified ciphertext.
    DecryptionFailed,
    /// A caller-supplied argument is out of range.
    InvalidInput(&'static str),
    /// The operating system random number generator failed.
    Random,
    /// An I/O error while reading or writing a stream.
    Io(std::io::Error),
}

impl Error {
    /// Stable machine-readable code, identical in every language binding.
    pub fn code(&self) -> &'static str {
        match self {
            Error::UnsupportedAlgorithm(_) => "UNSUPPORTED_ALGORITHM",
            Error::InvalidKey(_) => "INVALID_KEY",
            Error::WrongKeyType { .. } => "WRONG_KEY_TYPE",
            Error::InvalidCiphertext(_) => "INVALID_CIPHERTEXT",
            Error::UnsupportedVersion(_) => "UNSUPPORTED_VERSION",
            Error::DecryptionFailed => "DECRYPTION_FAILED",
            Error::InvalidInput(_) => "INVALID_INPUT",
            Error::Random => "RANDOM_FAILURE",
            Error::Io(_) => "IO_ERROR",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnsupportedAlgorithm(name) => write!(f, "unsupported algorithm: {name}"),
            Error::InvalidKey(why) => write!(f, "invalid key: {why}"),
            Error::WrongKeyType { expected, found } => {
                write!(f, "wrong key type: expected {expected}, got {found}")
            }
            Error::InvalidCiphertext(why) => write!(f, "invalid ciphertext: {why}"),
            Error::UnsupportedVersion(v) => write!(f, "unsupported format version: {v}"),
            Error::DecryptionFailed => {
                write!(
                    f,
                    "decryption failed: wrong key, wrong context, or modified data"
                )
            }
            Error::InvalidInput(why) => write!(f, "invalid input: {why}"),
            Error::Random => write!(f, "the system random number generator failed"),
            Error::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

/// Fill `buf` from the operating system CSPRNG.
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::Random)
}
