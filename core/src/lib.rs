//! # pqckit-core
//!
//! The shared cryptographic core behind every pqckit language binding.
//!
//! It does not implement any cryptographic primitive itself. It composes audited-in-the-open
//! RustCrypto implementations behind one small, misuse-resistant API:
//!
//! | Purpose | Algorithm | Standard | Implementation |
//! |---|---|---|---|
//! | Key establishment | ML-KEM-768, ML-KEM-1024 | FIPS 203 | `ml-kem` |
//! | Hybrid key establishment | X-Wing (X25519 + ML-KEM-768) | draft-connolly-cfrg-xwing-kem | `x-wing` |
//! | Signatures | ML-DSA-44/65/87 | FIPS 204 | `ml-dsa` |
//! | Hash-based signatures | SLH-DSA (12 parameter sets) | FIPS 205 | `slh-dsa` |
//! | Public-key encryption | HPKE base mode | RFC 9180, draft-ietf-hpke-pq | `hpke` |
//! | Data encryption | AES-256-GCM | NIST SP 800-38D | `aes-gcm` |
//! | Key derivation | HKDF-SHA256 | RFC 5869 | `hkdf` |
//!
//! ```
//! use pqckit_core::{decrypt, encrypt, generate_key_pair, KemAlgorithm};
//!
//! let keys = generate_key_pair(KemAlgorithm::DEFAULT)?;
//! let ciphertext = encrypt(b"Hello, World!", &keys.public_key, b"")?;
//! let plaintext = decrypt(&ciphertext, &keys.private_key, b"")?;
//! assert_eq!(plaintext, b"Hello, World!");
//! # Ok::<(), pqckit_core::Error>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod algorithm;
pub mod bindings;
pub mod encoding;
mod envelope;
mod error;
pub mod io;
mod kem;
mod keys;
mod sign;
mod symmetric;

pub use algorithm::{Algorithm, KemAlgorithm, SignatureAlgorithm};
pub use envelope::{decrypt, encrypt, Decryptor, Encryptor, CHUNK_SIZE};
pub use error::{Error, Result};
pub use kem::{decapsulate, encapsulate, generate_key_pair, Encapsulation};
pub use keys::{KeyPair, PrivateKey, PublicKey, FORMAT_VERSION};
pub use sign::{generate_signing_key_pair, sign, verify};
pub use symmetric::{
    derive_key, random_bytes, symmetric_decrypt, symmetric_encrypt, SYMMETRIC_KEY_LEN,
};
pub use zeroize::Zeroizing;

/// Library version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
