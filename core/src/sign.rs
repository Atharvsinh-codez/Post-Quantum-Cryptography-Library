//! Digital signatures: ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).
//!
//! Signatures are the raw encodings defined by the standards, produced with the hedged
//! (randomized) signing variant and an optional context string of at most 255 bytes.

use crate::algorithm::{Algorithm, SignatureAlgorithm};
use crate::error::{fill_random, Error, Result};
use crate::keys::{KeyPair, PrivateKey, PublicKey};
use getrandom::SysRng;
use ml_dsa::{EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use slh_dsa::ParameterSet as SlhParams;
use zeroize::{Zeroize, Zeroizing};

type RawKeyPair = (Vec<u8>, Zeroizing<Vec<u8>>);

/// Run a generic function with the concrete parameter set selected by a [`SignatureAlgorithm`].
macro_rules! dispatch_sig {
    ($alg:expr, $mldsa:ident, $slh:ident ( $($arg:expr),* )) => {
        match $alg {
            SignatureAlgorithm::MlDsa44 => $mldsa::<MlDsa44>($($arg),*),
            SignatureAlgorithm::MlDsa65 => $mldsa::<MlDsa65>($($arg),*),
            SignatureAlgorithm::MlDsa87 => $mldsa::<MlDsa87>($($arg),*),
            SignatureAlgorithm::SlhDsaSha2_128s => $slh::<slh_dsa::Sha2_128s>($($arg),*),
            SignatureAlgorithm::SlhDsaSha2_128f => $slh::<slh_dsa::Sha2_128f>($($arg),*),
            SignatureAlgorithm::SlhDsaSha2_192s => $slh::<slh_dsa::Sha2_192s>($($arg),*),
            SignatureAlgorithm::SlhDsaSha2_192f => $slh::<slh_dsa::Sha2_192f>($($arg),*),
            SignatureAlgorithm::SlhDsaSha2_256s => $slh::<slh_dsa::Sha2_256s>($($arg),*),
            SignatureAlgorithm::SlhDsaSha2_256f => $slh::<slh_dsa::Sha2_256f>($($arg),*),
            SignatureAlgorithm::SlhDsaShake128s => $slh::<slh_dsa::Shake128s>($($arg),*),
            SignatureAlgorithm::SlhDsaShake128f => $slh::<slh_dsa::Shake128f>($($arg),*),
            SignatureAlgorithm::SlhDsaShake192s => $slh::<slh_dsa::Shake192s>($($arg),*),
            SignatureAlgorithm::SlhDsaShake192f => $slh::<slh_dsa::Shake192f>($($arg),*),
            SignatureAlgorithm::SlhDsaShake256s => $slh::<slh_dsa::Shake256s>($($arg),*),
            SignatureAlgorithm::SlhDsaShake256f => $slh::<slh_dsa::Shake256f>($($arg),*),
        }
    };
}

// ---- ML-DSA ---------------------------------------------------------------------------------

fn mldsa_signing_key<P: MlDsaParams>(seed: &[u8]) -> Result<ml_dsa::SigningKey<P>> {
    let mut xi = ml_dsa::Seed::try_from(seed)
        .map_err(|_| Error::InvalidKey("ML-DSA private key must be a 32-byte seed"))?;
    let key = ml_dsa::SigningKey::<P>::from_seed(&xi);
    xi.zeroize();
    Ok(key)
}

fn mldsa_verifying_key<P: MlDsaParams>(raw: &[u8]) -> Result<ml_dsa::VerifyingKey<P>> {
    let encoded = EncodedVerifyingKey::<P>::try_from(raw)
        .map_err(|_| Error::InvalidKey("wrong ML-DSA public key length"))?;
    Ok(ml_dsa::VerifyingKey::<P>::decode(&encoded))
}

fn mldsa_generate<P: MlDsaParams>(_alg: SignatureAlgorithm) -> Result<RawKeyPair> {
    let mut seed = Zeroizing::new(vec![0u8; 32]);
    fill_random(&mut seed)?;
    let public = mldsa_public::<P>(_alg, &seed)?;
    Ok((public, seed))
}

fn mldsa_public<P: MlDsaParams>(_alg: SignatureAlgorithm, seed: &[u8]) -> Result<Vec<u8>> {
    use ml_dsa::Keypair;
    Ok(mldsa_signing_key::<P>(seed)?
        .verifying_key()
        .encode()
        .to_vec())
}

fn mldsa_validate_public<P: MlDsaParams>(raw: &[u8]) -> Result<()> {
    mldsa_verifying_key::<P>(raw).map(|_| ())
}

fn mldsa_validate_private<P: MlDsaParams>(_alg: SignatureAlgorithm, raw: &[u8]) -> Result<()> {
    if raw.len() == 32 {
        Ok(())
    } else {
        Err(Error::InvalidKey(
            "ML-DSA private key must be a 32-byte seed",
        ))
    }
}

fn mldsa_sign<P: MlDsaParams>(
    _alg: SignatureAlgorithm,
    private: &[u8],
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>> {
    let key = mldsa_signing_key::<P>(private)?;
    let signature = key
        .expanded_key()
        .sign_randomized(message, context, &mut SysRng)
        .map_err(|_| Error::Random)?;
    Ok(signature.encode().to_vec())
}

fn mldsa_verify<P: MlDsaParams>(
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<bool> {
    let key = mldsa_verifying_key::<P>(public)?;
    let Ok(signature) = ml_dsa::Signature::<P>::try_from(signature) else {
        return Ok(false);
    };
    Ok(key.verify_with_context(message, context, &signature))
}

// ---- SLH-DSA --------------------------------------------------------------------------------

fn slh_signing_key<P: SlhParams>(raw: &[u8]) -> Result<slh_dsa::SigningKey<P>> {
    slh_dsa::SigningKey::<P>::try_from(raw)
        .map_err(|_| Error::InvalidKey("wrong SLH-DSA private key length"))
}

fn slh_verifying_key<P: SlhParams>(raw: &[u8]) -> Result<slh_dsa::VerifyingKey<P>> {
    slh_dsa::VerifyingKey::<P>::try_from(raw)
        .map_err(|_| Error::InvalidKey("wrong SLH-DSA public key length"))
}

fn slh_generate<P: SlhParams>(alg: SignatureAlgorithm) -> Result<RawKeyPair> {
    let n = alg.public_key_len() / 2;
    let mut seeds = Zeroizing::new(vec![0u8; 3 * n]);
    fill_random(&mut seeds)?;
    let key = slh_dsa::SigningKey::<P>::slh_keygen_internal(
        &seeds[..n],
        &seeds[n..2 * n],
        &seeds[2 * n..],
    );
    let verifying: &slh_dsa::VerifyingKey<P> = key.as_ref();
    Ok((verifying.to_vec(), Zeroizing::new(key.to_vec())))
}

fn slh_public<P: SlhParams>(_alg: SignatureAlgorithm, raw: &[u8]) -> Result<Vec<u8>> {
    let key = slh_signing_key::<P>(raw)?;
    let verifying: &slh_dsa::VerifyingKey<P> = key.as_ref();
    Ok(verifying.to_vec())
}

fn slh_validate_public<P: SlhParams>(raw: &[u8]) -> Result<()> {
    slh_verifying_key::<P>(raw).map(|_| ())
}

fn slh_validate_private<P: SlhParams>(_alg: SignatureAlgorithm, raw: &[u8]) -> Result<()> {
    slh_signing_key::<P>(raw).map(|_| ())
}

fn slh_sign<P: SlhParams>(
    alg: SignatureAlgorithm,
    private: &[u8],
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>> {
    let key = slh_signing_key::<P>(private)?;
    let mut randomizer = vec![0u8; alg.public_key_len() / 2];
    fill_random(&mut randomizer)?;
    let signature = key
        .try_sign_with_context(message, context, Some(&randomizer))
        .map_err(|_| Error::InvalidInput("signing failed"))?;
    Ok(signature.to_vec())
}

fn slh_verify<P: SlhParams>(
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<bool> {
    let key = slh_verifying_key::<P>(public)?;
    let Ok(signature) = slh_dsa::Signature::<P>::try_from(signature) else {
        return Ok(false);
    };
    Ok(key
        .try_verify_with_context(message, context, &signature)
        .is_ok())
}

// ---- Public API -----------------------------------------------------------------------------

pub(crate) fn validate_public(alg: SignatureAlgorithm, raw: &[u8]) -> Result<()> {
    dispatch_sig!(alg, mldsa_validate_public, slh_validate_public(raw))
}

pub(crate) fn validate_private(alg: SignatureAlgorithm, raw: &[u8]) -> Result<()> {
    dispatch_sig!(alg, mldsa_validate_private, slh_validate_private(alg, raw))
}

pub(crate) fn public_from_private(alg: SignatureAlgorithm, raw: &[u8]) -> Result<Vec<u8>> {
    dispatch_sig!(alg, mldsa_public, slh_public(alg, raw))
}

fn expect_signature(algorithm: Algorithm, expected: &'static str) -> Result<SignatureAlgorithm> {
    match algorithm {
        Algorithm::Signature(a) => Ok(a),
        Algorithm::Kem(_) => Err(Error::WrongKeyType {
            expected,
            found: "encryption key",
        }),
    }
}

fn check_context(context: &[u8]) -> Result<()> {
    if context.len() > 255 {
        return Err(Error::InvalidInput(
            "signature context must be at most 255 bytes",
        ));
    }
    Ok(())
}

/// Generate a signing key pair.
pub fn generate_signing_key_pair(algorithm: SignatureAlgorithm) -> Result<KeyPair> {
    let (public, private) = dispatch_sig!(algorithm, mldsa_generate, slh_generate(algorithm))?;
    Ok(KeyPair::from_parts(
        Algorithm::Signature(algorithm),
        public,
        private,
    ))
}

/// Sign `message`. `context` is an optional domain-separation string (use `&[]` for none) that
/// the verifier must supply unchanged.
pub fn sign(message: &[u8], private_key: &PrivateKey, context: &[u8]) -> Result<Vec<u8>> {
    let alg = expect_signature(private_key.algorithm(), "signing private key")?;
    check_context(context)?;
    dispatch_sig!(
        alg,
        mldsa_sign,
        slh_sign(alg, private_key.raw_bytes(), message, context)
    )
}

/// Verify a signature. Returns `Ok(false)` for any signature that does not verify, including
/// one of the wrong length; returns an error only when the key itself is unusable.
pub fn verify(
    message: &[u8],
    signature: &[u8],
    public_key: &PublicKey,
    context: &[u8],
) -> Result<bool> {
    let alg = expect_signature(public_key.algorithm(), "signing public key")?;
    check_context(context)?;
    dispatch_sig!(
        alg,
        mldsa_verify,
        slh_verify(public_key.raw_bytes(), message, context, signature)
    )
}
