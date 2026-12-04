//! Public-key authenticated encryption.
//!
//! Construction: HPKE base mode (RFC 9180) with ML-KEM-768, ML-KEM-1024 (KEM identifiers from
//! draft-ietf-hpke-pq) or X-Wing as the KEM, HKDF-SHA256 as the KDF and AES-256-GCM as the AEAD,
//! all provided by the `hpke` crate.
//!
//! Binary layout: `"PQC" | version (1) | KEM id | encapsulated key | chunk*`.
//!
//! The plaintext is split into 64 KiB chunks. Each chunk is sealed by the HPKE context, which
//! increments its nonce counter per chunk, with a one-byte AAD: `0x00` for intermediate chunks
//! and `0x01` for the final one. Reordered, dropped, duplicated or truncated chunks therefore
//! fail authentication. The caller-supplied context string is bound through the HPKE `info`
//! parameter.

use crate::algorithm::KemAlgorithm;
use crate::error::{Error, Result};
use crate::kem::{dispatch_kem, expect_kem, parse_private, parse_public};
use crate::keys::{PrivateKey, PublicKey, FORMAT_VERSION};
use hpke::aead::{AeadCtxR, AeadCtxS, AesGcm256};
use hpke::kdf::HkdfSha256;
use hpke::kem::{MlKem1024, MlKem768, XWing};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zeroize::{Zeroize, Zeroizing};

/// Plaintext bytes per chunk.
pub const CHUNK_SIZE: usize = 64 * 1024;

const TAG_LEN: usize = 16;
const SEALED_CHUNK_LEN: usize = CHUNK_SIZE + TAG_LEN;
const MAGIC: &[u8; 3] = b"PQC";
const HEADER_LEN: usize = 5;
const INFO_PREFIX: &[u8] = b"pqckit/v1/encrypt\0";
const AAD_CHUNK: &[u8] = &[0x00];
const AAD_FINAL: &[u8] = &[0x01];

fn build_info(context: &[u8]) -> Vec<u8> {
    [INFO_PREFIX, context].concat()
}

trait Sealer: Send {
    fn seal_chunk(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>>;
}

impl<K: Kem> Sealer for AeadCtxS<AesGcm256, HkdfSha256, K>
where
    Self: Send,
{
    fn seal_chunk(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        self.seal(plaintext, aad)
            .map_err(|_| Error::InvalidInput("message too long"))
    }
}

trait Opener: Send {
    fn open_chunk(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>>;
}

impl<K: Kem> Opener for AeadCtxR<AesGcm256, HkdfSha256, K>
where
    Self: Send,
{
    fn open_chunk(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        self.open(ciphertext, aad)
            .map_err(|_| Error::DecryptionFailed)
    }
}

fn setup_sender<K: Kem>(public: &[u8], info: &[u8]) -> Result<(Vec<u8>, Box<dyn Sealer>)>
where
    AeadCtxS<AesGcm256, HkdfSha256, K>: Send + 'static,
{
    let public = parse_public::<K>(public)?;
    let (encapped, ctx) =
        hpke::setup_sender::<AesGcm256, HkdfSha256, K>(&OpModeS::Base, &public, info)
            .map_err(|_| Error::InvalidKey("encapsulation failed"))?;
    Ok((encapped.to_bytes().to_vec(), Box::new(ctx)))
}

fn setup_receiver<K: Kem>(private: &[u8], encapped: &[u8], info: &[u8]) -> Result<Box<dyn Opener>>
where
    AeadCtxR<AesGcm256, HkdfSha256, K>: Send + 'static,
{
    let private = parse_private::<K>(private)?;
    let encapped = K::EncappedKey::from_bytes(encapped)
        .map_err(|_| Error::InvalidCiphertext("malformed encapsulated key"))?;
    let ctx =
        hpke::setup_receiver::<AesGcm256, HkdfSha256, K>(&OpModeR::Base, &private, &encapped, info)
            .map_err(|_| Error::DecryptionFailed)?;
    Ok(Box::new(ctx))
}

/// Incremental encryption to a recipient's public key. Memory use is bounded by one chunk.
pub struct Encryptor {
    sealer: Box<dyn Sealer>,
    header: Option<Vec<u8>>,
    buffer: Zeroizing<Vec<u8>>,
    finished: bool,
}

impl Encryptor {
    /// Start encrypting to `recipient`. `context` is optional associated data (use `&[]` for
    /// none) that must be supplied unchanged to decrypt.
    pub fn new(recipient: &PublicKey, context: &[u8]) -> Result<Self> {
        let alg = expect_kem(recipient.algorithm(), "encryption public key")?;
        let info = build_info(context);
        let (encapped, sealer) = dispatch_kem!(alg, setup_sender(recipient.raw_bytes(), &info))?;
        let mut header = Vec::with_capacity(HEADER_LEN + encapped.len());
        header.extend_from_slice(MAGIC);
        header.push(FORMAT_VERSION);
        header.push(alg.id());
        header.extend_from_slice(&encapped);
        Ok(Self {
            sealer,
            header: Some(header),
            buffer: Zeroizing::new(Vec::new()),
            finished: false,
        })
    }

    /// Feed plaintext; returns any ciphertext bytes that are ready.
    pub fn update(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.finished {
            return Err(Error::InvalidInput("encryptor already finished"));
        }
        let mut out = self.header.take().unwrap_or_default();
        self.buffer.extend_from_slice(plaintext);
        // The last chunk is held back so that `finish` can mark it as final.
        let mut offset = 0;
        while self.buffer.len() - offset > CHUNK_SIZE {
            let chunk = &self.buffer[offset..offset + CHUNK_SIZE];
            out.extend_from_slice(&self.sealer.seal_chunk(chunk, AAD_CHUNK)?);
            offset += CHUNK_SIZE;
        }
        if offset > 0 {
            let rest = Zeroizing::new(self.buffer[offset..].to_vec());
            self.buffer.zeroize();
            self.buffer = rest;
        }
        Ok(out)
    }

    /// Finish the stream; returns the final ciphertext bytes.
    pub fn finish(&mut self) -> Result<Vec<u8>> {
        if self.finished {
            return Err(Error::InvalidInput("encryptor already finished"));
        }
        self.finished = true;
        let mut out = self.header.take().unwrap_or_default();
        out.extend_from_slice(&self.sealer.seal_chunk(&self.buffer, AAD_FINAL)?);
        self.buffer.zeroize();
        Ok(out)
    }
}

/// Incremental decryption. Plaintext returned by [`Decryptor::update`] is authenticated, but the
/// stream as a whole is only known to be complete once [`Decryptor::finish`] succeeds.
pub struct Decryptor {
    private_key: PrivateKey,
    algorithm: KemAlgorithm,
    info: Vec<u8>,
    opener: Option<Box<dyn Opener>>,
    buffer: Vec<u8>,
    finished: bool,
}

impl Decryptor {
    /// Start decrypting with `private_key`. `context` must equal the value used to encrypt.
    pub fn new(private_key: &PrivateKey, context: &[u8]) -> Result<Self> {
        let algorithm = expect_kem(private_key.algorithm(), "encryption private key")?;
        Ok(Self {
            private_key: private_key.clone(),
            algorithm,
            info: build_info(context),
            opener: None,
            buffer: Vec::new(),
            finished: false,
        })
    }

    fn try_read_header(&mut self) -> Result<()> {
        if self.buffer.len() < HEADER_LEN {
            return Ok(());
        }
        if &self.buffer[..3] != MAGIC {
            return Err(Error::InvalidCiphertext("not a pqckit ciphertext"));
        }
        if self.buffer[3] != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(self.buffer[3]));
        }
        let alg = KemAlgorithm::from_id(self.buffer[4]).ok_or_else(|| {
            Error::UnsupportedAlgorithm(format!("algorithm id 0x{:02x}", self.buffer[4]))
        })?;
        if alg != self.algorithm {
            return Err(Error::WrongKeyType {
                expected: alg.name(),
                found: self.algorithm.name(),
            });
        }
        let header_end = HEADER_LEN + alg.ciphertext_len();
        if self.buffer.len() < header_end {
            return Ok(());
        }
        let opener = dispatch_kem!(
            alg,
            setup_receiver(
                self.private_key.raw_bytes(),
                &self.buffer[HEADER_LEN..header_end],
                &self.info
            )
        )?;
        self.opener = Some(opener);
        self.buffer.drain(..header_end);
        Ok(())
    }

    /// Feed ciphertext; returns any plaintext bytes that are ready.
    pub fn update(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if self.finished {
            return Err(Error::InvalidInput("decryptor already finished"));
        }
        self.buffer.extend_from_slice(ciphertext);
        if self.opener.is_none() {
            self.try_read_header()?;
        }
        let Some(opener) = self.opener.as_mut() else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut offset = 0;
        // The last chunk is held back so that `finish` can check the final marker.
        while self.buffer.len() - offset > SEALED_CHUNK_LEN {
            let chunk = &self.buffer[offset..offset + SEALED_CHUNK_LEN];
            out.extend_from_slice(&opener.open_chunk(chunk, AAD_CHUNK)?);
            offset += SEALED_CHUNK_LEN;
        }
        self.buffer.drain(..offset);
        Ok(out)
    }

    /// Finish the stream; returns the final plaintext bytes or fails if the ciphertext was
    /// truncated or modified.
    pub fn finish(&mut self) -> Result<Vec<u8>> {
        if self.finished {
            return Err(Error::InvalidInput("decryptor already finished"));
        }
        self.finished = true;
        let Some(opener) = self.opener.as_mut() else {
            return Err(Error::InvalidCiphertext("truncated header"));
        };
        if self.buffer.len() < TAG_LEN {
            return Err(Error::InvalidCiphertext("truncated ciphertext"));
        }
        opener.open_chunk(&self.buffer, AAD_FINAL)
    }
}

/// Encrypt `plaintext` to `recipient` in one call. Returns the binary ciphertext.
pub fn encrypt(plaintext: &[u8], recipient: &PublicKey, context: &[u8]) -> Result<Vec<u8>> {
    let mut encryptor = Encryptor::new(recipient, context)?;
    let mut out = encryptor.update(plaintext)?;
    out.extend_from_slice(&encryptor.finish()?);
    Ok(out)
}

/// Decrypt a binary ciphertext produced by [`encrypt`] or an [`Encryptor`].
pub fn decrypt(ciphertext: &[u8], private_key: &PrivateKey, context: &[u8]) -> Result<Vec<u8>> {
    let mut decryptor = Decryptor::new(private_key, context)?;
    let mut out = Zeroizing::new(decryptor.update(ciphertext)?);
    // Nothing is returned unless the whole message authenticates.
    out.extend_from_slice(&decryptor.finish()?);
    Ok(std::mem::take(&mut *out))
}
