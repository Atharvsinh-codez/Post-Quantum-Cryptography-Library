//! String-keyed API shared by the language bindings (WebAssembly, Python, C, mobile).
//!
//! Keys cross the language boundary in their text form (`pqpk_...`, `pqsk_...`) and algorithms
//! as names, so every binding stays a thin wrapper with identical behaviour.

use crate::algorithm::{Algorithm, KemAlgorithm, SignatureAlgorithm};
use crate::encoding::{
    ciphertext_from_text, CIPHERTEXT_PREFIX, PRIVATE_KEY_PREFIX, PUBLIC_KEY_PREFIX,
};
use crate::error::{Error, Result};
use crate::keys::{PrivateKey, PublicKey};
use crate::sign as signing;
use crate::{envelope, kem};
use std::borrow::Cow;
use zeroize::Zeroizing;

/// A key pair in text form: `(public key, private key)`.
pub type TextKeyPair = (String, Zeroizing<String>);

/// Generate an encryption key pair. An empty `algorithm` selects ML-KEM-768.
pub fn generate_key_pair(algorithm: &str) -> Result<TextKeyPair> {
    let algorithm = match algorithm {
        "" => KemAlgorithm::DEFAULT,
        name => name.parse::<KemAlgorithm>().map_err(|e| {
            if name.parse::<SignatureAlgorithm>().is_ok() {
                Error::InvalidInput("this is a signature algorithm; use generate_signing_key_pair")
            } else {
                e
            }
        })?,
    };
    let pair = kem::generate_key_pair(algorithm)?;
    Ok((pair.public_key.to_text(), pair.private_key.to_text()))
}

/// Generate a signing key pair. An empty `algorithm` selects ML-DSA-65.
pub fn generate_signing_key_pair(algorithm: &str) -> Result<TextKeyPair> {
    let algorithm = match algorithm {
        "" => SignatureAlgorithm::DEFAULT,
        name => name.parse::<SignatureAlgorithm>().map_err(|e| {
            if name.parse::<KemAlgorithm>().is_ok() {
                Error::InvalidInput("this is an encryption algorithm; use generate_key_pair")
            } else {
                e
            }
        })?,
    };
    let pair = signing::generate_signing_key_pair(algorithm)?;
    Ok((pair.public_key.to_text(), pair.private_key.to_text()))
}

/// Accept a ciphertext in binary or text (`pqct_...`) form.
pub fn ciphertext_to_binary(ciphertext: &[u8]) -> Result<Cow<'_, [u8]>> {
    let trimmed = ciphertext.trim_ascii();
    if trimmed.starts_with(CIPHERTEXT_PREFIX.as_bytes()) {
        let text = std::str::from_utf8(trimmed)
            .map_err(|_| Error::InvalidCiphertext("not valid base64url"))?;
        return ciphertext_from_text(text).map(Cow::Owned);
    }
    Ok(Cow::Borrowed(ciphertext))
}

/// Encrypt to a public key. Returns the binary ciphertext.
pub fn encrypt(data: &[u8], public_key: &str, context: &[u8]) -> Result<Vec<u8>> {
    envelope::encrypt(data, &PublicKey::from_text(public_key)?, context)
}

/// Decrypt a binary or text ciphertext.
pub fn decrypt(ciphertext: &[u8], private_key: &str, context: &[u8]) -> Result<Vec<u8>> {
    let private_key = PrivateKey::from_text(private_key)?;
    envelope::decrypt(&ciphertext_to_binary(ciphertext)?, &private_key, context)
}

/// Start a streaming encryption.
pub fn encryptor(public_key: &str, context: &[u8]) -> Result<envelope::Encryptor> {
    envelope::Encryptor::new(&PublicKey::from_text(public_key)?, context)
}

/// Start a streaming decryption.
pub fn decryptor(private_key: &str, context: &[u8]) -> Result<envelope::Decryptor> {
    envelope::Decryptor::new(&PrivateKey::from_text(private_key)?, context)
}

/// Sign a message. Returns the raw signature.
pub fn sign(message: &[u8], private_key: &str, context: &[u8]) -> Result<Vec<u8>> {
    signing::sign(message, &PrivateKey::from_text(private_key)?, context)
}

/// Verify a raw signature.
pub fn verify(message: &[u8], signature: &[u8], public_key: &str, context: &[u8]) -> Result<bool> {
    signing::verify(
        message,
        signature,
        &PublicKey::from_text(public_key)?,
        context,
    )
}

/// Establish a shared secret. Returns `(shared secret, KEM ciphertext)`.
pub fn encapsulate(public_key: &str) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    let result = kem::encapsulate(&PublicKey::from_text(public_key)?)?;
    Ok((result.shared_secret, result.ciphertext))
}

/// Recover a shared secret from a KEM ciphertext.
pub fn decapsulate(ciphertext: &[u8], private_key: &str) -> Result<Zeroizing<Vec<u8>>> {
    kem::decapsulate(ciphertext, &PrivateKey::from_text(private_key)?)
}

/// Recompute the public key that belongs to a private key.
pub fn public_key_from_private(private_key: &str) -> Result<String> {
    Ok(PrivateKey::from_text(private_key)?.public_key()?.to_text())
}

/// What a key is, without revealing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    /// `"public"` or `"private"`.
    pub kind: &'static str,
    /// Canonical algorithm name.
    pub algorithm: &'static str,
    /// `"encryption"` or `"signing"`.
    pub usage: &'static str,
    /// SHA-256 fingerprint of the public key, lowercase hex.
    pub fingerprint: String,
}

/// Describe a key in text form.
pub fn key_info(key: &str) -> Result<KeyInfo> {
    let (kind, public) = if key.trim().starts_with(PRIVATE_KEY_PREFIX) {
        ("private", PrivateKey::from_text(key)?.public_key()?)
    } else {
        ("public", PublicKey::from_text(key)?)
    };
    Ok(KeyInfo {
        kind,
        algorithm: public.algorithm().name(),
        usage: public.algorithm().usage(),
        fingerprint: public.fingerprint(),
    })
}

/// Export a text key as `"bytes"` (versioned binary container) or `"raw"` (the encoding defined
/// by the algorithm's standard, for use with other implementations).
pub fn export_key(key: &str, format: &str) -> Result<Zeroizing<Vec<u8>>> {
    let is_private = key.trim().starts_with(PRIVATE_KEY_PREFIX);
    match (format, is_private) {
        ("bytes", true) => Ok(PrivateKey::from_text(key)?.to_bytes()),
        ("bytes", false) => Ok(Zeroizing::new(PublicKey::from_text(key)?.to_bytes())),
        ("raw", true) => Ok(Zeroizing::new(
            PrivateKey::from_text(key)?.raw_bytes().to_vec(),
        )),
        ("raw", false) => Ok(Zeroizing::new(
            PublicKey::from_text(key)?.raw_bytes().to_vec(),
        )),
        _ => Err(Error::InvalidInput(
            "key format must be \"bytes\" or \"raw\"",
        )),
    }
}

/// Import a key and return its text form.
///
/// * `"text"`: `data` is a UTF-8 `pqpk_`/`pqsk_` string; it is validated and normalized.
/// * `"bytes"`: `data` is the versioned binary container.
/// * `"raw"`: `data` is the standard encoding; `kind` (`"public"` or `"private"`) and
///   `algorithm` are required because raw keys do not describe themselves.
pub fn import_key(
    data: &[u8],
    format: &str,
    kind: &str,
    algorithm: &str,
) -> Result<Zeroizing<String>> {
    let public = |key: PublicKey| Zeroizing::new(key.to_text());
    match format {
        "text" => {
            let text =
                std::str::from_utf8(data).map_err(|_| Error::InvalidKey("not valid text"))?;
            if text.trim().starts_with(PRIVATE_KEY_PREFIX) {
                Ok(PrivateKey::from_text(text)?.to_text())
            } else {
                PublicKey::from_text(text).map(public)
            }
        }
        "bytes" => match PublicKey::from_bytes(data) {
            Ok(key) => Ok(public(key)),
            Err(Error::WrongKeyType { .. }) => Ok(PrivateKey::from_bytes(data)?.to_text()),
            Err(e) => Err(e),
        },
        "raw" => {
            let algorithm = algorithm.parse::<Algorithm>()?;
            match kind {
                "public" => PublicKey::from_raw(algorithm, data).map(public),
                "private" => Ok(PrivateKey::from_raw(algorithm, data)?.to_text()),
                _ => Err(Error::InvalidInput(
                    "raw keys need a kind: \"public\" or \"private\"",
                )),
            }
        }
        _ => Err(Error::InvalidInput(
            "key format must be \"text\", \"bytes\" or \"raw\"",
        )),
    }
}

/// True if `key` looks like a pqckit public key in text form.
pub fn is_public_key_text(key: &str) -> bool {
    key.trim().starts_with(PUBLIC_KEY_PREFIX)
}

/// Static facts about one supported algorithm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgorithmInfo {
    /// Canonical name.
    pub name: &'static str,
    /// `"encryption"` or `"signing"`.
    pub usage: &'static str,
    /// The specification that defines the algorithm.
    pub standard: &'static str,
    /// NIST security category (1, 2, 3 or 5).
    pub security_category: u8,
    /// True if this is the default for its usage.
    pub is_default: bool,
    /// True if the algorithm combines classical and post-quantum components.
    pub is_hybrid: bool,
    /// Raw public key length in bytes.
    pub public_key_len: usize,
    /// Raw private key length in bytes.
    pub private_key_len: usize,
    /// KEM ciphertext length (encryption) or signature length (signing) in bytes.
    pub output_len: usize,
}

/// List every supported algorithm.
pub fn algorithms() -> Vec<AlgorithmInfo> {
    let kems = KemAlgorithm::ALL.into_iter().map(|a| AlgorithmInfo {
        name: a.name(),
        usage: "encryption",
        standard: a.standard(),
        security_category: a.security_category(),
        is_default: a == KemAlgorithm::DEFAULT,
        is_hybrid: a.is_hybrid(),
        public_key_len: a.public_key_len(),
        private_key_len: a.private_key_len(),
        output_len: a.ciphertext_len(),
    });
    let signatures = SignatureAlgorithm::ALL.into_iter().map(|a| AlgorithmInfo {
        name: a.name(),
        usage: "signing",
        standard: a.standard(),
        security_category: a.security_category(),
        is_default: a == SignatureAlgorithm::DEFAULT,
        is_hybrid: false,
        public_key_len: a.public_key_len(),
        private_key_len: a.private_key_len(),
        output_len: a.signature_len(),
    });
    kems.chain(signatures).collect()
}
