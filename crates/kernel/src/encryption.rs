//! JSON Web Encryption (RFC 7516): encrypting to another's public key, and
//! reading what was encrypted to one of Hodor's.
//!
//! A port, because Hodor implements no cryptography of its own: the
//! adapter writes and reads the format over a library. It lives in the
//! kernel because the keys context decrypts and the OAuth context
//! encrypts. See `docs/architecture/contexts/keys.md`, "JSON Web
//! Encryption", and Decision 0096.

use crate::{DomainError, PublicKey, Secret};
use std::fmt;

/// The code of every refusal to read or open an object, whatever failed.
pub const UNDECRYPTABLE: &str = "encryption.undecryptable";

/// The one error of an object that does not read or does not open. It
/// names no reason: which check failed is never told.
#[must_use]
pub fn undecryptable() -> DomainError {
    DomainError::invalid(UNDECRYPTABLE, "the encrypted object does not decrypt")
}

/// The key management algorithms Hodor offers (RFC 7518, section 4). There
/// is no way to name `RSA1_5`, `dir`, a key wrap with a shared key or a
/// password-based algorithm here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyManagement {
    /// RSA with OAEP, SHA-1 and MGF1 with SHA-1.
    RsaOaep,
    /// RSA with OAEP, SHA-256 and MGF1 with SHA-256.
    RsaOaep256,
    /// Agreement on P-256, the agreed key used directly as the content key.
    EcdhEs,
    /// Agreement on P-256, the agreed key wrapping the content key with
    /// AES-128 key wrap.
    EcdhEsA128Kw,
    /// Agreement on P-256, the agreed key wrapping the content key with
    /// AES-256 key wrap.
    EcdhEsA256Kw,
}

impl KeyManagement {
    /// Every algorithm offered, as discovery lists them.
    pub const ALL: [Self; 5] = [
        Self::RsaOaep,
        Self::RsaOaep256,
        Self::EcdhEs,
        Self::EcdhEsA128Kw,
        Self::EcdhEsA256Kw,
    ];

    /// The name RFC 7518 gives it, which is also the stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RsaOaep => "RSA-OAEP",
            Self::RsaOaep256 => "RSA-OAEP-256",
            Self::EcdhEs => "ECDH-ES",
            Self::EcdhEsA128Kw => "ECDH-ES+A128KW",
            Self::EcdhEsA256Kw => "ECDH-ES+A256KW",
        }
    }

    /// The algorithm of this exact name. Any other name, `RSA1_5` and `dir`
    /// among them, is refused by not being one of these.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|algorithm| algorithm.as_str() == name)
    }

    /// Whether the content key is agreed with an ephemeral key on P-256,
    /// rather than encrypted with RSA.
    #[must_use]
    pub const fn is_agreement(self) -> bool {
        matches!(self, Self::EcdhEs | Self::EcdhEsA128Kw | Self::EcdhEsA256Kw)
    }

    /// Whether a key of this kind can receive an object of this algorithm:
    /// an RSA key for RSA-OAEP, a point on P-256 for the agreements.
    #[must_use]
    pub const fn fits(self, key: &PublicKey) -> bool {
        match key {
            PublicKey::Rsa { .. } => matches!(self, Self::RsaOaep | Self::RsaOaep256),
            PublicKey::P256 { .. } => self.is_agreement(),
            PublicKey::Ed25519 { .. } => false,
        }
    }
}

/// The content encryption algorithms Hodor offers (RFC 7518, section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentEncryption {
    /// AES-128 in CBC mode with HMAC SHA-256 truncated to 16 bytes. The
    /// default of OpenID Connect when a client names only the algorithm.
    A128CbcHs256,
    /// AES-256 in CBC mode with HMAC SHA-512 truncated to 32 bytes.
    A256CbcHs512,
    /// AES-128 in GCM mode.
    A128Gcm,
    /// AES-256 in GCM mode.
    A256Gcm,
}

impl ContentEncryption {
    /// Every algorithm offered, as discovery lists them.
    pub const ALL: [Self; 4] = [
        Self::A128CbcHs256,
        Self::A256CbcHs512,
        Self::A128Gcm,
        Self::A256Gcm,
    ];

    /// The one OpenID Connect Registration takes when a client names a key
    /// management algorithm and no content encryption.
    pub const DEFAULT: Self = Self::A128CbcHs256;

    /// The name RFC 7518 gives it, which is also the stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A128CbcHs256 => "A128CBC-HS256",
            Self::A256CbcHs512 => "A256CBC-HS512",
            Self::A128Gcm => "A128GCM",
            Self::A256Gcm => "A256GCM",
        }
    }

    /// The algorithm of this exact name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|algorithm| algorithm.as_str() == name)
    }

    /// The length of its content key, in bytes: for AES-CBC with HMAC, the
    /// key of the HMAC and the key of the cipher together.
    #[must_use]
    pub const fn key_length(self) -> usize {
        match self {
            Self::A128CbcHs256 | Self::A256Gcm => 32,
            Self::A256CbcHs512 => 64,
            Self::A128Gcm => 16,
        }
    }

    /// The length of its initialization vector, in bytes.
    #[must_use]
    pub const fn iv_length(self) -> usize {
        match self {
            Self::A128CbcHs256 | Self::A256CbcHs512 => 16,
            Self::A128Gcm | Self::A256Gcm => 12,
        }
    }

    /// The length of its authentication tag, in bytes.
    #[must_use]
    pub const fn tag_length(self) -> usize {
        match self {
            Self::A128CbcHs256 | Self::A128Gcm | Self::A256Gcm => 16,
            Self::A256CbcHs512 => 32,
        }
    }
}

/// The public key an object is encrypted to, and the `kid` that names it,
/// if it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientKey {
    /// Written as the header's `kid` when present.
    pub key_id: Option<String>,
    /// An RSA key or a point on P-256.
    pub key: PublicKey,
}

/// An encrypted object whose header was read and checked, in the compact
/// serialization. Nothing here is secret: it is what anyone who holds the
/// object can read. Made by [`JsonWebEncryption::read`].
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedObject {
    /// The protected header exactly as it arrived, base64url: the
    /// additional authenticated data.
    pub protected: String,
    /// Its `alg`.
    pub key_management: KeyManagement,
    /// Its `enc`.
    pub content_encryption: ContentEncryption,
    /// Its `kid`, if any.
    pub key_id: Option<String>,
    /// Its `cty`, if any.
    pub content_type: Option<String>,
    /// The encrypted or wrapped content key; empty for `ECDH-ES`.
    pub encrypted_key: Vec<u8>,
    /// Its `epk`, for an agreement: the sender's ephemeral key on P-256.
    pub ephemeral_key: Option<PublicKey>,
    /// Its `apu`, decoded; empty when absent.
    pub party_u: Vec<u8>,
    /// Its `apv`, decoded; empty when absent.
    pub party_v: Vec<u8>,
    /// The initialization vector.
    pub iv: Vec<u8>,
    /// The ciphertext.
    pub ciphertext: Vec<u8>,
    /// The authentication tag.
    pub tag: Vec<u8>,
}

impl fmt::Debug for EncryptedObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedObject")
            .field("key_management", &self.key_management)
            .field("content_encryption", &self.content_encryption)
            .field("key_id", &self.key_id)
            .field("ciphertext", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

/// Writes and reads JSON Web Encryption in the compact serialization.
///
/// Reading and opening are apart because the private key of a tenant
/// never leaves its key provider: the caller reads the object, has the
/// provider recover the content key or the shared secret from it, and
/// opens the object with what was recovered.
pub trait JsonWebEncryption: Send + Sync {
    /// Encrypts `plaintext` to `recipient` with `key_management` and
    /// `content`. `content_type`, when given, is written as `cty`.
    ///
    /// # Errors
    ///
    /// Returns `encryption.recipient_unusable` for a key the algorithm
    /// cannot use: of another kind, an RSA key shorter than 2048 bits, a
    /// point not on P-256.
    fn encrypt(
        &self,
        plaintext: &[u8],
        recipient: &RecipientKey,
        key_management: KeyManagement,
        content: ContentEncryption,
        content_type: Option<&str>,
    ) -> Result<String, DomainError>;

    /// Reads `compact` and checks its header and the lengths of its parts.
    ///
    /// # Errors
    ///
    /// Returns [`undecryptable`], whatever is wrong.
    fn read(&self, compact: &str) -> Result<EncryptedObject, DomainError>;

    /// Opens `object` with what the key provider recovered from it: the
    /// content key for RSA-OAEP, the shared secret for an agreement, or
    /// nothing when the provider could not recover it. Every failure takes
    /// the same steps to the tag.
    ///
    /// # Errors
    ///
    /// Returns [`undecryptable`], whatever is wrong.
    fn open(
        &self,
        object: &EncryptedObject,
        recovered: Option<&Secret<Vec<u8>>>,
    ) -> Result<Secret<Vec<u8>>, DomainError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_names_offered_are_read() {
        for algorithm in KeyManagement::ALL {
            assert_eq!(
                KeyManagement::from_name(algorithm.as_str()),
                Some(algorithm)
            );
        }
        for content in ContentEncryption::ALL {
            assert_eq!(
                ContentEncryption::from_name(content.as_str()),
                Some(content)
            );
        }
        for refused in [
            "RSA1_5",
            "dir",
            "A128KW",
            "A256KW",
            "A128GCMKW",
            "PBES2-HS256+A128KW",
            "ECDH-ES+A192KW",
            "rsa-oaep",
            "",
        ] {
            assert_eq!(KeyManagement::from_name(refused), None, "{refused}");
        }
        for refused in ["A192CBC-HS384", "A192GCM", "a128gcm"] {
            assert_eq!(ContentEncryption::from_name(refused), None, "{refused}");
        }
    }

    #[test]
    fn a_key_fits_the_algorithms_of_its_kind() {
        let rsa = PublicKey::Rsa {
            modulus: vec![1],
            exponent: vec![1],
        };
        let point = PublicKey::P256 {
            x: vec![0; 32],
            y: vec![0; 32],
        };
        let edwards = PublicKey::Ed25519 { x: vec![0; 32] };
        assert!(KeyManagement::RsaOaep.fits(&rsa));
        assert!(!KeyManagement::RsaOaep.fits(&point));
        assert!(KeyManagement::EcdhEsA256Kw.fits(&point));
        assert!(!KeyManagement::EcdhEs.fits(&rsa));
        assert!(
            KeyManagement::ALL
                .iter()
                .all(|algorithm| !algorithm.fits(&edwards))
        );
    }

    #[test]
    fn every_refusal_is_the_same_error() {
        assert_eq!(undecryptable().code(), UNDECRYPTABLE);
    }
}
