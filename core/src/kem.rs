//! Key establishment: ML-KEM (FIPS 203) and the X-Wing hybrid, via the `hpke` crate's KEM types.

use crate::algorithm::{Algorithm, KemAlgorithm};
use crate::error::{fill_random, Error, Result};
use crate::keys::{KeyPair, PrivateKey, PublicKey};
use hpke::kem::{MlKem1024, MlKem768, XWing};
use hpke::{Deserializable, Kem, Serializable};
use zeroize::Zeroizing;

/// Run a generic function with the concrete KEM type selected by a [`KemAlgorithm`].
macro_rules! dispatch_kem {
    ($alg:expr, $func:ident ( $($arg:expr),* )) => {
        match $alg {
            KemAlgorithm::MlKem768 => $func::<MlKem768>($($arg),*),
            KemAlgorithm::MlKem1024 => $func::<MlKem1024>($($arg),*),
            KemAlgorithm::XWing => $func::<XWing>($($arg),*),
        }
    };
}
pub(crate) use dispatch_kem;

pub(crate) fn parse_public<K: Kem>(raw: &[u8]) -> Result<K::PublicKey> {
    K::PublicKey::from_bytes(raw).map_err(|_| Error::InvalidKey("public key failed validation"))
}

pub(crate) fn parse_private<K: Kem>(raw: &[u8]) -> Result<K::PrivateKey> {
    K::PrivateKey::from_bytes(raw).map_err(|_| Error::InvalidKey("private key failed validation"))
}

fn generate_generic<K: Kem>() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let mut seed = Zeroizing::new(vec![0u8; K::PrivateKey::size()]);
    fill_random(&mut seed)?;
    let private = parse_private::<K>(&seed)?;
    let public = K::sk_to_pk(&private).to_bytes().to_vec();
    Ok((public, seed))
}

fn public_from_private_generic<K: Kem>(raw: &[u8]) -> Result<Vec<u8>> {
    Ok(K::sk_to_pk(&parse_private::<K>(raw)?).to_bytes().to_vec())
}

fn validate_public_generic<K: Kem>(raw: &[u8]) -> Result<()> {
    parse_public::<K>(raw).map(|_| ())
}

fn validate_private_generic<K: Kem>(raw: &[u8]) -> Result<()> {
    parse_private::<K>(raw).map(|_| ())
}

fn encapsulate_generic<K: Kem>(public: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    let public = parse_public::<K>(public)?;
    let (secret, encapped) =
        K::encap(&public, None).map_err(|_| Error::InvalidKey("encapsulation failed"))?;
    Ok((
        Zeroizing::new(secret.0.to_vec()),
        encapped.to_bytes().to_vec(),
    ))
}

fn decapsulate_generic<K: Kem>(private: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let private = parse_private::<K>(private)?;
    let encapped = K::EncappedKey::from_bytes(ciphertext)
        .map_err(|_| Error::InvalidCiphertext("wrong KEM ciphertext length"))?;
    let secret = K::decap(&private, None, &encapped).map_err(|_| Error::DecryptionFailed)?;
    Ok(Zeroizing::new(secret.0.to_vec()))
}

pub(crate) fn validate_public(alg: KemAlgorithm, raw: &[u8]) -> Result<()> {
    dispatch_kem!(alg, validate_public_generic(raw))
}

pub(crate) fn validate_private(alg: KemAlgorithm, raw: &[u8]) -> Result<()> {
    dispatch_kem!(alg, validate_private_generic(raw))
}

pub(crate) fn public_from_private(alg: KemAlgorithm, raw: &[u8]) -> Result<Vec<u8>> {
    dispatch_kem!(alg, public_from_private_generic(raw))
}

pub(crate) fn expect_kem(algorithm: Algorithm, expected: &'static str) -> Result<KemAlgorithm> {
    match algorithm {
        Algorithm::Kem(a) => Ok(a),
        Algorithm::Signature(_) => Err(Error::WrongKeyType {
            expected,
            found: "signing key",
        }),
    }
}

/// Generate an encryption key pair.
pub fn generate_key_pair(algorithm: KemAlgorithm) -> Result<KeyPair> {
    let (public, private) = dispatch_kem!(algorithm, generate_generic())?;
    Ok(KeyPair::from_parts(
        Algorithm::Kem(algorithm),
        public,
        private,
    ))
}

/// The output of [`encapsulate`].
pub struct Encapsulation {
    /// 32-byte secret shared with the holder of the private key. Never send this.
    pub shared_secret: Zeroizing<Vec<u8>>,
    /// Send this to the holder of the private key so they can derive the same secret.
    pub ciphertext: Vec<u8>,
}

/// Establish a shared secret with the owner of `public_key`.
///
/// Returns the secret together with a KEM ciphertext that the recipient passes to
/// [`decapsulate`]. This is the post-quantum replacement for an ECDH/X25519 key agreement.
pub fn encapsulate(public_key: &PublicKey) -> Result<Encapsulation> {
    let alg = expect_kem(public_key.algorithm(), "encryption public key")?;
    let (shared_secret, ciphertext) =
        dispatch_kem!(alg, encapsulate_generic(public_key.raw_bytes()))?;
    Ok(Encapsulation {
        shared_secret,
        ciphertext,
    })
}

/// Recover the shared secret from a KEM ciphertext produced by [`encapsulate`].
///
/// ML-KEM uses implicit rejection: a modified ciphertext yields a different secret rather than an
/// error, so always confirm the secret by using it (for example with authenticated encryption).
pub fn decapsulate(ciphertext: &[u8], private_key: &PrivateKey) -> Result<Zeroizing<Vec<u8>>> {
    let alg = expect_kem(private_key.algorithm(), "encryption private key")?;
    dispatch_kem!(
        alg,
        decapsulate_generic(private_key.raw_bytes(), ciphertext)
    )
}
