//! Versioned, self-describing key containers.
//!
//! Binary layout: `"PQK" | version (1) | kind (1 = public, 2 = private) | algorithm id | raw key`.
//! Text layout: `pqpk_` or `pqsk_` followed by the unpadded base64url of the binary layout.
//!
//! The raw key is the encoding defined by the algorithm's standard: the FIPS 203 encapsulation
//! key, the FIPS 204/205 public key, or the X-Wing public key. Private keys are stored as seeds
//! for ML-KEM (64 bytes, `d || z`), ML-DSA (32 bytes, `xi`) and X-Wing (32 bytes), and as the
//! FIPS 205 private key for SLH-DSA.

use crate::algorithm::Algorithm;
use crate::encoding::{base64url_encode, PRIVATE_KEY_PREFIX, PUBLIC_KEY_PREFIX};
use crate::error::{Error, Result};
use crate::{kem, sign};
use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;
use zeroize::Zeroizing;

/// Current key and ciphertext format version.
pub const FORMAT_VERSION: u8 = 1;

const KEY_MAGIC: &[u8; 3] = b"PQK";
const KIND_PUBLIC: u8 = 1;
const KIND_PRIVATE: u8 = 2;
const HEADER_LEN: usize = 6;

fn encode_container(kind: u8, algorithm: Algorithm, raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + raw.len());
    out.extend_from_slice(KEY_MAGIC);
    out.push(FORMAT_VERSION);
    out.push(kind);
    out.push(algorithm.id());
    out.extend_from_slice(raw);
    out
}

fn decode_container(bytes: &[u8], want_kind: u8) -> Result<(Algorithm, &[u8])> {
    if bytes.len() < HEADER_LEN || &bytes[..3] != KEY_MAGIC {
        return Err(Error::InvalidKey("not a pqckit key"));
    }
    if bytes[3] != FORMAT_VERSION {
        return Err(Error::UnsupportedVersion(bytes[3]));
    }
    match (bytes[4], want_kind) {
        (kind, want) if kind == want => {}
        (KIND_PRIVATE, KIND_PUBLIC) => {
            return Err(Error::WrongKeyType {
                expected: "public key",
                found: "private key",
            })
        }
        (KIND_PUBLIC, KIND_PRIVATE) => {
            return Err(Error::WrongKeyType {
                expected: "private key",
                found: "public key",
            })
        }
        _ => return Err(Error::InvalidKey("unknown key kind")),
    }
    let algorithm = Algorithm::from_id(bytes[5])
        .ok_or_else(|| Error::UnsupportedAlgorithm(format!("algorithm id 0x{:02x}", bytes[5])))?;
    Ok((algorithm, &bytes[HEADER_LEN..]))
}

fn decode_text(text: &str, want_prefix: &str) -> Result<Zeroizing<Vec<u8>>> {
    let text = text.trim();
    let body = match text.strip_prefix(want_prefix) {
        Some(body) => body,
        None if text.starts_with(PRIVATE_KEY_PREFIX) => {
            return Err(Error::WrongKeyType {
                expected: "public key",
                found: "private key",
            })
        }
        None if text.starts_with(PUBLIC_KEY_PREFIX) => {
            return Err(Error::WrongKeyType {
                expected: "private key",
                found: "public key",
            })
        }
        None => return Err(Error::InvalidKey("missing pqpk_ or pqsk_ prefix")),
    };
    Base64UrlUnpadded::decode_vec(body)
        .map(Zeroizing::new)
        .map_err(|_| Error::InvalidKey("not valid base64url"))
}

/// A public key: an encryption key (ML-KEM, X-Wing) or a verification key (ML-DSA, SLH-DSA).
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    algorithm: Algorithm,
    raw: Vec<u8>,
}

impl PublicKey {
    /// Build a public key from the raw encoding defined by the algorithm's standard.
    pub fn from_raw(algorithm: Algorithm, raw: &[u8]) -> Result<Self> {
        if raw.len() != algorithm.public_key_len() {
            return Err(Error::InvalidKey(
                "wrong public key length for this algorithm",
            ));
        }
        match algorithm {
            Algorithm::Kem(a) => kem::validate_public(a, raw)?,
            Algorithm::Signature(a) => sign::validate_public(a, raw)?,
        }
        Ok(Self {
            algorithm,
            raw: raw.to_vec(),
        })
    }

    /// Parse the versioned binary form produced by [`PublicKey::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (algorithm, raw) = decode_container(bytes, KIND_PUBLIC)?;
        Self::from_raw(algorithm, raw)
    }

    /// Parse the text form (`pqpk_...`) produced by [`PublicKey::to_text`].
    pub fn from_text(text: &str) -> Result<Self> {
        Self::from_bytes(&decode_text(text, PUBLIC_KEY_PREFIX)?)
    }

    /// The algorithm this key belongs to.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The raw key bytes as defined by the algorithm's standard.
    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Versioned binary form.
    pub fn to_bytes(&self) -> Vec<u8> {
        encode_container(KIND_PUBLIC, self.algorithm, &self.raw)
    }

    /// Text form (`pqpk_...`), safe to store in JSON, environment variables or databases.
    pub fn to_text(&self) -> String {
        format!("{PUBLIC_KEY_PREFIX}{}", base64url_encode(&self.to_bytes()))
    }

    /// SHA-256 of the versioned binary form, as lowercase hex. Useful as a key identifier.
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.to_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("algorithm", &self.algorithm.name())
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_text())
    }
}

impl FromStr for PublicKey {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::from_text(s)
    }
}

/// A private key. The key material is wiped from memory when the value is dropped and is never
/// printed by `Debug`.
#[derive(Clone)]
pub struct PrivateKey {
    algorithm: Algorithm,
    raw: Zeroizing<Vec<u8>>,
}

impl PrivateKey {
    /// Build a private key from its raw form (seed for ML-KEM, ML-DSA and X-Wing; FIPS 205
    /// private key for SLH-DSA).
    pub fn from_raw(algorithm: Algorithm, raw: &[u8]) -> Result<Self> {
        if raw.len() != algorithm.private_key_len() {
            return Err(Error::InvalidKey(
                "wrong private key length for this algorithm",
            ));
        }
        match algorithm {
            Algorithm::Kem(a) => kem::validate_private(a, raw)?,
            Algorithm::Signature(a) => sign::validate_private(a, raw)?,
        }
        Ok(Self {
            algorithm,
            raw: Zeroizing::new(raw.to_vec()),
        })
    }

    /// Parse the versioned binary form produced by [`PrivateKey::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (algorithm, raw) = decode_container(bytes, KIND_PRIVATE)?;
        Self::from_raw(algorithm, raw)
    }

    /// Parse the text form (`pqsk_...`) produced by [`PrivateKey::to_text`].
    pub fn from_text(text: &str) -> Result<Self> {
        Self::from_bytes(&decode_text(text, PRIVATE_KEY_PREFIX)?)
    }

    /// The algorithm this key belongs to.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The raw private key bytes. Handle with care.
    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Versioned binary form. Handle with care.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(encode_container(KIND_PRIVATE, self.algorithm, &self.raw))
    }

    /// Text form (`pqsk_...`). Handle with care.
    pub fn to_text(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{PRIVATE_KEY_PREFIX}{}",
            base64url_encode(&self.to_bytes())
        ))
    }

    /// Recompute the matching public key.
    pub fn public_key(&self) -> Result<PublicKey> {
        let raw = match self.algorithm {
            Algorithm::Kem(a) => kem::public_from_private(a, &self.raw)?,
            Algorithm::Signature(a) => sign::public_from_private(a, &self.raw)?,
        };
        Ok(PublicKey {
            algorithm: self.algorithm,
            raw,
        })
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("algorithm", &self.algorithm.name())
            .field("key", &"[redacted]")
            .finish()
    }
}

impl FromStr for PrivateKey {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::from_text(s)
    }
}

/// A freshly generated public/private key pair.
#[derive(Clone, Debug)]
pub struct KeyPair {
    /// Share this key.
    pub public_key: PublicKey,
    /// Keep this key secret.
    pub private_key: PrivateKey,
}

impl KeyPair {
    pub(crate) fn from_parts(
        algorithm: Algorithm,
        public: Vec<u8>,
        private: Zeroizing<Vec<u8>>,
    ) -> Self {
        Self {
            public_key: PublicKey {
                algorithm,
                raw: public,
            },
            private_key: PrivateKey {
                algorithm,
                raw: private,
            },
        }
    }
}
