//! Symmetric helpers: AES-256-GCM with a caller-held key, HKDF-SHA256, and random bytes.
//!
//! Use these after [`crate::encapsulate`]/[`crate::decapsulate`] to protect a session.

use crate::error::{fill_random, Error, Result};
use crate::keys::FORMAT_VERSION;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Length in bytes of a symmetric key.
pub const SYMMETRIC_KEY_LEN: usize = 32;

const MAGIC: &[u8; 3] = b"PQS";
const HEADER_LEN: usize = 4;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

fn cipher(key: &[u8]) -> Result<Aes256Gcm> {
    Aes256Gcm::new_from_slice(key).map_err(|_| Error::InvalidKey("symmetric key must be 32 bytes"))
}

/// Encrypt with AES-256-GCM under a 32-byte key and a fresh random 96-bit nonce.
///
/// Layout: `"PQS" | version (1) | nonce (12) | ciphertext and tag`. Because nonces are random,
/// rotate the key before encrypting 2^32 messages with it.
pub fn symmetric_encrypt(plaintext: &[u8], key: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = cipher(key)?;
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    let sealed = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::InvalidInput("message too long"))?;
    let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + sealed.len());
    out.extend_from_slice(MAGIC);
    out.push(FORMAT_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Decrypt the output of [`symmetric_encrypt`].
pub fn symmetric_decrypt(ciphertext: &[u8], key: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = cipher(key)?;
    if ciphertext.len() < HEADER_LEN || &ciphertext[..3] != MAGIC {
        return Err(Error::InvalidCiphertext(
            "not a pqckit symmetric ciphertext",
        ));
    }
    if ciphertext[3] != FORMAT_VERSION {
        return Err(Error::UnsupportedVersion(ciphertext[3]));
    }
    if ciphertext.len() < HEADER_LEN + NONCE_LEN + TAG_LEN {
        return Err(Error::InvalidCiphertext("truncated ciphertext"));
    }
    let (nonce, sealed) = ciphertext[HEADER_LEN..].split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("length checked above");
    cipher
        .decrypt(&Nonce::from(nonce), Payload { msg: sealed, aad })
        .map_err(|_| Error::DecryptionFailed)
}

/// Derive `length` bytes of key material with HKDF-SHA256.
///
/// `info` should name the purpose of the derived key so that different uses of the same secret
/// give independent keys.
pub fn derive_key(
    secret: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if secret.len() < 16 {
        return Err(Error::InvalidInput(
            "input secret must be at least 16 bytes",
        ));
    }
    if length == 0 || length > 255 * 32 {
        return Err(Error::InvalidInput(
            "derived key length must be between 1 and 8160 bytes",
        ));
    }
    let salt = (!salt.is_empty()).then_some(salt);
    let mut out = Zeroizing::new(vec![0u8; length]);
    Hkdf::<Sha256>::new(salt, secret)
        .expand(info, &mut out)
        .map_err(|_| Error::InvalidInput("derived key length out of range"))?;
    Ok(out)
}

/// Return `length` bytes from the operating system CSPRNG.
pub fn random_bytes(length: usize) -> Result<Vec<u8>> {
    let mut out = vec![0u8; length];
    fill_random(&mut out)?;
    Ok(out)
}
