//! Cryptography adapter.
//!
//! Hodor implements no cryptography of its own. This crate connects the
//! ports that contexts define to audited libraries; replacing a library is
//! a change to this crate only. See `docs/decisions/0008-cryptography.md`.

mod breached_passwords;
mod bundle_signing;
mod certificate;
mod certificates;
mod digest;
mod encryption;
mod hmac;
mod keys;
mod password;
mod random;
mod sealing;
mod signature;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use breached_passwords::{
    BreachedPasswordFile, BreachedPasswordRange, DEFAULT_RANGE_ADDRESS, RANGE_LENGTH,
    RANGE_TIME_LIMIT,
};
pub use bundle_signing::BundleSigningKey;
pub use certificate::X509CertificateCheck;
pub use certificates::{UriConstraints, X509Certificates, check_path, trust_anchor};
pub use digest::Sha256Digest;
pub use encryption::{AwsLcEncryption, MAX_OBJECT_BYTES, recover_with_p256, recover_with_rsa};
pub use hmac::{AwsLcHmacSha1, AwsLcHmacSha256};
pub use keys::LocalKeyProvider;
pub use password::{Argon2Parameters, Argon2idHasher, HashingLimits};
pub use random::OsRandom;
pub use sealing::SecretKeys;
pub use signature::AwsLcVerifier;
