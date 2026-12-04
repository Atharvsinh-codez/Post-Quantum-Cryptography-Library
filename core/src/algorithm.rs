//! Supported algorithms and their fixed sizes.

use crate::error::{Error, Result};
use std::fmt;
use std::str::FromStr;

fn normalize(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Key-establishment algorithms. Used by `encrypt`/`decrypt` and `encapsulate`/`decapsulate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KemAlgorithm {
    /// ML-KEM-768 (FIPS 203), NIST security category 3. The default.
    MlKem768,
    /// ML-KEM-1024 (FIPS 203), NIST security category 5.
    MlKem1024,
    /// X-Wing: hybrid of X25519 and ML-KEM-768 (draft-connolly-cfrg-xwing-kem).
    XWing,
}

impl KemAlgorithm {
    /// The algorithm used when none is specified.
    pub const DEFAULT: Self = Self::MlKem768;
    /// Every supported key-establishment algorithm.
    pub const ALL: [Self; 3] = [Self::MlKem768, Self::MlKem1024, Self::XWing];

    /// Canonical name, for example `"ML-KEM-768"`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
            Self::XWing => "X-Wing",
        }
    }

    pub(crate) const fn id(self) -> u8 {
        match self {
            Self::MlKem768 => 0x01,
            Self::MlKem1024 => 0x02,
            Self::XWing => 0x10,
        }
    }

    pub(crate) fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.id() == id)
    }

    /// Length in bytes of a raw public (encapsulation) key.
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
            Self::XWing => 1216,
        }
    }

    /// Length in bytes of a raw private key. pqckit stores the seed form.
    pub const fn private_key_len(self) -> usize {
        match self {
            Self::MlKem768 | Self::MlKem1024 => 64,
            Self::XWing => 32,
        }
    }

    /// Length in bytes of a KEM ciphertext (encapsulated key).
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
            Self::XWing => 1120,
        }
    }

    /// Length in bytes of the shared secret.
    pub const fn shared_secret_len(self) -> usize {
        32
    }

    /// True when the algorithm combines a classical and a post-quantum component.
    pub const fn is_hybrid(self) -> bool {
        matches!(self, Self::XWing)
    }

    /// The specification that defines the algorithm.
    pub const fn standard(self) -> &'static str {
        match self {
            Self::MlKem768 | Self::MlKem1024 => "FIPS 203",
            Self::XWing => "draft-connolly-cfrg-xwing-kem",
        }
    }

    /// NIST security category of the post-quantum component.
    pub const fn security_category(self) -> u8 {
        match self {
            Self::MlKem768 | Self::XWing => 3,
            Self::MlKem1024 => 5,
        }
    }
}

impl fmt::Display for KemAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for KemAlgorithm {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match normalize(s).as_str() {
            "mlkem768" => Ok(Self::MlKem768),
            "mlkem1024" => Ok(Self::MlKem1024),
            "xwing" | "hybrid" => Ok(Self::XWing),
            _ => Err(Error::UnsupportedAlgorithm(s.to_owned())),
        }
    }
}

macro_rules! signature_algorithms {
    ($( $variant:ident => $name:literal, $id:literal, pk $pk:literal, sk $sk:literal, sig $sig:literal; )+) => {
        /// Digital signature algorithms. Used by `sign`/`verify`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[allow(non_camel_case_types)]
        pub enum SignatureAlgorithm {
            $(
                #[doc = $name]
                $variant,
            )+
        }

        impl SignatureAlgorithm {
            /// Every supported signature algorithm.
            pub const ALL: [Self; signature_algorithms!(@count $($variant)+)] = [$(Self::$variant),+];

            /// Canonical name, for example `"ML-DSA-65"`.
            pub const fn name(self) -> &'static str {
                match self { $(Self::$variant => $name),+ }
            }

            pub(crate) const fn id(self) -> u8 {
                match self { $(Self::$variant => $id),+ }
            }

            /// Length in bytes of a raw public (verifying) key.
            pub const fn public_key_len(self) -> usize {
                match self { $(Self::$variant => $pk),+ }
            }

            /// Length in bytes of a raw private key as stored by pqckit.
            pub const fn private_key_len(self) -> usize {
                match self { $(Self::$variant => $sk),+ }
            }

            /// Length in bytes of a signature.
            pub const fn signature_len(self) -> usize {
                match self { $(Self::$variant => $sig),+ }
            }
        }
    };
    (@count $head:ident $($tail:ident)*) => { 1 + signature_algorithms!(@count $($tail)*) };
    (@count) => { 0 };
}

signature_algorithms! {
    MlDsa44 => "ML-DSA-44", 0x21, pk 1312, sk 32, sig 2420;
    MlDsa65 => "ML-DSA-65", 0x22, pk 1952, sk 32, sig 3309;
    MlDsa87 => "ML-DSA-87", 0x23, pk 2592, sk 32, sig 4627;
    SlhDsaSha2_128s => "SLH-DSA-SHA2-128s", 0x40, pk 32, sk 64, sig 7856;
    SlhDsaSha2_128f => "SLH-DSA-SHA2-128f", 0x41, pk 32, sk 64, sig 17088;
    SlhDsaSha2_192s => "SLH-DSA-SHA2-192s", 0x42, pk 48, sk 96, sig 16224;
    SlhDsaSha2_192f => "SLH-DSA-SHA2-192f", 0x43, pk 48, sk 96, sig 35664;
    SlhDsaSha2_256s => "SLH-DSA-SHA2-256s", 0x44, pk 64, sk 128, sig 29792;
    SlhDsaSha2_256f => "SLH-DSA-SHA2-256f", 0x45, pk 64, sk 128, sig 49856;
    SlhDsaShake128s => "SLH-DSA-SHAKE-128s", 0x48, pk 32, sk 64, sig 7856;
    SlhDsaShake128f => "SLH-DSA-SHAKE-128f", 0x49, pk 32, sk 64, sig 17088;
    SlhDsaShake192s => "SLH-DSA-SHAKE-192s", 0x4a, pk 48, sk 96, sig 16224;
    SlhDsaShake192f => "SLH-DSA-SHAKE-192f", 0x4b, pk 48, sk 96, sig 35664;
    SlhDsaShake256s => "SLH-DSA-SHAKE-256s", 0x4c, pk 64, sk 128, sig 29792;
    SlhDsaShake256f => "SLH-DSA-SHAKE-256f", 0x4d, pk 64, sk 128, sig 49856;
}

impl SignatureAlgorithm {
    /// The algorithm used when none is specified.
    pub const DEFAULT: Self = Self::MlDsa65;

    pub(crate) fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.id() == id)
    }

    /// True for the hash-based SLH-DSA family (FIPS 205).
    pub const fn is_hash_based(self) -> bool {
        !matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }

    /// The specification that defines the algorithm.
    pub const fn standard(self) -> &'static str {
        if self.is_hash_based() {
            "FIPS 205"
        } else {
            "FIPS 204"
        }
    }

    /// NIST security category.
    pub const fn security_category(self) -> u8 {
        match self {
            Self::MlDsa44 => 2,
            Self::MlDsa65 => 3,
            Self::MlDsa87 => 5,
            // SLH-DSA: derived from the hash output size n (16, 24 or 32 bytes).
            _ => match self.public_key_len() {
                32 => 1,
                48 => 3,
                _ => 5,
            },
        }
    }
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for SignatureAlgorithm {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        let wanted = normalize(s);
        Self::ALL
            .into_iter()
            .find(|a| normalize(a.name()) == wanted)
            .ok_or_else(|| Error::UnsupportedAlgorithm(s.to_owned()))
    }
}

/// Any algorithm a key can belong to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// A key-establishment (encryption) algorithm.
    Kem(KemAlgorithm),
    /// A digital signature algorithm.
    Signature(SignatureAlgorithm),
}

impl Algorithm {
    /// Canonical name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Kem(a) => a.name(),
            Self::Signature(a) => a.name(),
        }
    }

    pub(crate) const fn id(self) -> u8 {
        match self {
            Self::Kem(a) => a.id(),
            Self::Signature(a) => a.id(),
        }
    }

    pub(crate) fn from_id(id: u8) -> Option<Self> {
        KemAlgorithm::from_id(id)
            .map(Self::Kem)
            .or_else(|| SignatureAlgorithm::from_id(id).map(Self::Signature))
    }

    /// `"encryption"` or `"signing"`.
    pub const fn usage(self) -> &'static str {
        match self {
            Self::Kem(_) => "encryption",
            Self::Signature(_) => "signing",
        }
    }

    pub(crate) const fn public_key_len(self) -> usize {
        match self {
            Self::Kem(a) => a.public_key_len(),
            Self::Signature(a) => a.public_key_len(),
        }
    }

    pub(crate) const fn private_key_len(self) -> usize {
        match self {
            Self::Kem(a) => a.private_key_len(),
            Self::Signature(a) => a.private_key_len(),
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Algorithm {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        s.parse::<KemAlgorithm>()
            .map(Self::Kem)
            .or_else(|_| s.parse::<SignatureAlgorithm>().map(Self::Signature))
    }
}
