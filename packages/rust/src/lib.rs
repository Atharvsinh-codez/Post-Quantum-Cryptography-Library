//! # pqckit
//!
//! Post-quantum cryptography with a small, secure-by-default API.
//!
//! ```
//! use pqckit::PQC;
//!
//! // Encryption (ML-KEM-768 + HPKE + AES-256-GCM)
//! let keys = PQC::generate_key_pair()?;
//! let encrypted = PQC::encrypt("Hello, World!", &keys.public_key)?;
//! let decrypted = PQC::decrypt(&encrypted, &keys.private_key)?;
//! assert_eq!(decrypted, "Hello, World!");
//!
//! // Signatures (ML-DSA-65)
//! let signing = PQC::generate_signing_key_pair()?;
//! let signature = PQC::sign("message", &signing.private_key)?;
//! assert!(PQC::verify("message", &signature, &signing.public_key)?);
//! # Ok::<(), pqckit::Error>(())
//! ```
//!
//! [`PQC`] covers the common cases with default algorithms and no parameters to choose. Every
//! function of the underlying core (explicit algorithms, context strings, streaming) is
//! re-exported at the crate root, for example [`encrypt`], [`sign`] and [`Encryptor`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub use pqckit_core::*;

use pqckit_core::encoding::{
    base64url_decode, base64url_encode, ciphertext_from_text, ciphertext_to_text, CIPHERTEXT_PREFIX,
};
use std::borrow::Cow;
use std::path::Path;

/// A ciphertext in either form: text (`pqct_...`) or binary.
pub trait CiphertextInput {
    /// The binary ciphertext.
    fn to_binary(&self) -> Result<Cow<'_, [u8]>>;
}

impl CiphertextInput for str {
    fn to_binary(&self) -> Result<Cow<'_, [u8]>> {
        ciphertext_from_text(self).map(Cow::Owned)
    }
}

impl CiphertextInput for String {
    fn to_binary(&self) -> Result<Cow<'_, [u8]>> {
        self.as_str().to_binary()
    }
}

impl CiphertextInput for [u8] {
    fn to_binary(&self) -> Result<Cow<'_, [u8]>> {
        if self.starts_with(CIPHERTEXT_PREFIX.as_bytes()) {
            let text = std::str::from_utf8(self)
                .map_err(|_| Error::InvalidCiphertext("not valid base64url"))?;
            return ciphertext_from_text(text).map(Cow::Owned);
        }
        Ok(Cow::Borrowed(self))
    }
}

impl CiphertextInput for Vec<u8> {
    fn to_binary(&self) -> Result<Cow<'_, [u8]>> {
        self.as_slice().to_binary()
    }
}

/// A signature in either form: base64url text or raw bytes.
pub trait SignatureInput {
    /// The raw signature bytes, or `None` when the text is not valid base64url.
    fn to_raw(&self) -> Option<Cow<'_, [u8]>>;
}

impl SignatureInput for str {
    fn to_raw(&self) -> Option<Cow<'_, [u8]>> {
        base64url_decode(self).ok().map(Cow::Owned)
    }
}

impl SignatureInput for String {
    fn to_raw(&self) -> Option<Cow<'_, [u8]>> {
        self.as_str().to_raw()
    }
}

impl SignatureInput for [u8] {
    fn to_raw(&self) -> Option<Cow<'_, [u8]>> {
        Some(Cow::Borrowed(self))
    }
}

impl SignatureInput for Vec<u8> {
    fn to_raw(&self) -> Option<Cow<'_, [u8]>> {
        Some(Cow::Borrowed(self))
    }
}

/// The high-level API. Every method uses the default algorithms: ML-KEM-768 for encryption and
/// ML-DSA-65 for signatures, unless the key you pass belongs to another algorithm.
pub struct PQC;

impl PQC {
    /// Generate an ML-KEM-768 encryption key pair.
    pub fn generate_key_pair() -> Result<KeyPair> {
        generate_key_pair(KemAlgorithm::DEFAULT)
    }

    /// Generate an encryption key pair for a specific algorithm.
    pub fn generate_key_pair_with(algorithm: KemAlgorithm) -> Result<KeyPair> {
        generate_key_pair(algorithm)
    }

    /// Generate an ML-DSA-65 signing key pair.
    pub fn generate_signing_key_pair() -> Result<KeyPair> {
        generate_signing_key_pair(SignatureAlgorithm::DEFAULT)
    }

    /// Generate a signing key pair for a specific algorithm.
    pub fn generate_signing_key_pair_with(algorithm: SignatureAlgorithm) -> Result<KeyPair> {
        generate_signing_key_pair(algorithm)
    }

    /// Encrypt text or bytes. Returns a text ciphertext (`pqct_...`) that is safe to store in
    /// JSON, databases and URLs.
    pub fn encrypt(data: impl AsRef<[u8]>, public_key: &PublicKey) -> Result<String> {
        encrypt(data.as_ref(), public_key, b"").map(|c| ciphertext_to_text(&c))
    }

    /// Decrypt to text. Accepts the text or binary ciphertext form.
    pub fn decrypt<C: CiphertextInput + ?Sized>(
        ciphertext: &C,
        private_key: &PrivateKey,
    ) -> Result<String> {
        String::from_utf8(Self::decrypt_bytes(ciphertext, private_key)?)
            .map_err(|_| Error::InvalidInput("plaintext is not UTF-8 text; use decrypt_bytes"))
    }

    /// Encrypt bytes. Returns the compact binary ciphertext.
    pub fn encrypt_bytes(data: impl AsRef<[u8]>, public_key: &PublicKey) -> Result<Vec<u8>> {
        encrypt(data.as_ref(), public_key, b"")
    }

    /// Decrypt to bytes. Accepts the text or binary ciphertext form.
    pub fn decrypt_bytes<C: CiphertextInput + ?Sized>(
        ciphertext: &C,
        private_key: &PrivateKey,
    ) -> Result<Vec<u8>> {
        decrypt(&ciphertext.to_binary()?, private_key, b"")
    }

    /// Serialize a value as JSON and encrypt it. Returns a text ciphertext.
    #[cfg(feature = "json")]
    pub fn encrypt_json<T: serde::Serialize + ?Sized>(
        value: &T,
        public_key: &PublicKey,
    ) -> Result<String> {
        let json = Zeroizing::new(
            serde_json::to_vec(value)
                .map_err(|_| Error::InvalidInput("value cannot be serialized as JSON"))?,
        );
        Self::encrypt(&*json, public_key)
    }

    /// Decrypt and parse a JSON value.
    #[cfg(feature = "json")]
    pub fn decrypt_json<T, C>(ciphertext: &C, private_key: &PrivateKey) -> Result<T>
    where
        T: serde::de::DeserializeOwned,
        C: CiphertextInput + ?Sized,
    {
        let json = Zeroizing::new(Self::decrypt_bytes(ciphertext, private_key)?);
        serde_json::from_slice(&json)
            .map_err(|_| Error::InvalidInput("plaintext is not the expected JSON"))
    }

    /// Encrypt a file with bounded memory. Returns the number of plaintext bytes.
    pub fn encrypt_file(
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        public_key: &PublicKey,
    ) -> Result<u64> {
        io::encrypt_file(source, destination, public_key, b"")
    }

    /// Decrypt a file with bounded memory. The destination is only created if the whole file
    /// authenticates.
    pub fn decrypt_file(
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        private_key: &PrivateKey,
    ) -> Result<u64> {
        io::decrypt_file(source, destination, private_key, b"")
    }

    /// Sign text or bytes. Returns the signature as base64url text.
    pub fn sign(message: impl AsRef<[u8]>, private_key: &PrivateKey) -> Result<String> {
        Self::sign_bytes(message, private_key).map(|s| base64url_encode(&s))
    }

    /// Sign text or bytes. Returns the raw signature defined by FIPS 204 or FIPS 205.
    pub fn sign_bytes(message: impl AsRef<[u8]>, private_key: &PrivateKey) -> Result<Vec<u8>> {
        sign(message.as_ref(), private_key, b"")
    }

    /// Verify a signature given as base64url text or raw bytes. Returns `Ok(false)` when the
    /// signature does not match.
    pub fn verify<S: SignatureInput + ?Sized>(
        message: impl AsRef<[u8]>,
        signature: &S,
        public_key: &PublicKey,
    ) -> Result<bool> {
        match signature.to_raw() {
            Some(raw) => verify(message.as_ref(), &raw, public_key, b""),
            // Still reject unusable keys consistently before reporting a bad signature.
            None => verify(message.as_ref(), &[], public_key, b""),
        }
    }

    /// Establish a shared secret with the owner of `public_key`. Send the returned ciphertext to
    /// them; they call [`PQC::decapsulate`].
    pub fn encapsulate(public_key: &PublicKey) -> Result<Encapsulation> {
        encapsulate(public_key)
    }

    /// Recover the shared secret from a KEM ciphertext.
    pub fn decapsulate(ciphertext: &[u8], private_key: &PrivateKey) -> Result<Zeroizing<Vec<u8>>> {
        decapsulate(ciphertext, private_key)
    }

    /// Import a public key from its text form (`pqpk_...`).
    pub fn import_public_key(text: &str) -> Result<PublicKey> {
        PublicKey::from_text(text)
    }

    /// Import a private key from its text form (`pqsk_...`).
    pub fn import_private_key(text: &str) -> Result<PrivateKey> {
        PrivateKey::from_text(text)
    }
}
