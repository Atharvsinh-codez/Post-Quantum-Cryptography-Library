//! Text encodings for keys, ciphertexts and signatures.

use crate::error::{Error, Result};
use base64ct::{Base64UrlUnpadded, Encoding};

/// Prefix of a text-encoded public key.
pub const PUBLIC_KEY_PREFIX: &str = "pqpk_";
/// Prefix of a text-encoded private key.
pub const PRIVATE_KEY_PREFIX: &str = "pqsk_";
/// Prefix of a text-encoded ciphertext.
pub const CIPHERTEXT_PREFIX: &str = "pqct_";

/// Encode bytes as unpadded base64url.
pub fn base64url_encode(data: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(data)
}

/// Decode unpadded base64url. Surrounding whitespace is ignored.
pub fn base64url_decode(text: &str) -> Result<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(text.trim())
        .map_err(|_| Error::InvalidInput("not valid base64url"))
}

/// Encode a binary ciphertext as text (`pqct_...`).
pub fn ciphertext_to_text(ciphertext: &[u8]) -> String {
    format!("{CIPHERTEXT_PREFIX}{}", base64url_encode(ciphertext))
}

/// Decode a text ciphertext (`pqct_...`) back to its binary form.
pub fn ciphertext_from_text(text: &str) -> Result<Vec<u8>> {
    let body = text
        .trim()
        .strip_prefix(CIPHERTEXT_PREFIX)
        .ok_or(Error::InvalidCiphertext("missing pqct_ prefix"))?;
    Base64UrlUnpadded::decode_vec(body).map_err(|_| Error::InvalidCiphertext("not valid base64url"))
}
