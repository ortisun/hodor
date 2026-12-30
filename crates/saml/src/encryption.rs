//! XML Encryption 1.1, restricted to one inline content key and an entire element.
//! https://www.w3.org/TR/xmlenc-core1/#sec-Alg-AES-GCM
use crate::{
    IdentityProviderKey,
    names::{SHA256, SIGNATURE},
};
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom as _, SystemRandom},
    rsa::{OAEP_SHA256_MGF1SHA256, OaepPublicEncryptingKey, PublicEncryptingKey},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use zeroize::Zeroizing;

const ENC: &str = "http://www.w3.org/2001/04/xmlenc#";
const ENC11: &str = "http://www.w3.org/2009/xmlenc11#";
const GCM: &str = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
const OAEP: &str = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
const MGF: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha256";
const ELEMENT: &str = "http://www.w3.org/2001/04/xmlenc#Element";

/// An explicitly configured recipient, independent of request signing keys.
pub struct EncryptionKey(OaepPublicEncryptingKey);

impl std::fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptionKey").finish_non_exhaustive()
    }
}

impl EncryptionKey {
    /// Read a pinned RSA encryption certificate in PEM or base64 DER.
    #[must_use]
    pub fn from_certificate(text: &str) -> Option<Self> {
        if text.len() > 16 * 1024 {
            return None;
        }
        let key = IdentityProviderKey::from_certificate(text).ok()?;
        let public = PublicEncryptingKey::from_der(key.subject_public_key_info()).ok()?;
        Some(Self(OaepPublicEncryptingKey::new(public).ok()?))
    }

    pub(crate) fn encrypt(&self, element: &[u8]) -> Option<String> {
        let random = SystemRandom::new();
        let mut cek = Zeroizing::new([0; 32]);
        random.fill(cek.as_mut()).ok()?;
        let mut nonce = [0; 12];
        random.fill(&mut nonce).ok()?;
        let mut wrapped = vec![0; self.0.ciphertext_size()];
        let wrapped = self
            .0
            .encrypt(&OAEP_SHA256_MGF1SHA256, cek.as_ref(), &mut wrapped, None)
            .ok()?;
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, cek.as_ref()).ok()?);
        let mut ciphertext = element.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut ciphertext,
        )
        .ok()?;
        let cipher = STANDARD.encode([nonce.as_slice(), &ciphertext].concat());
        let key = STANDARD.encode(wrapped);
        Some(format!(
            r#"<x:EncryptedData xmlns:x="{ENC}" xmlns:e="{ENC11}" xmlns:ds="{SIGNATURE}" Type="{ELEMENT}"><x:EncryptionMethod Algorithm="{GCM}"/><ds:KeyInfo><x:EncryptedKey><x:EncryptionMethod Algorithm="{OAEP}"><ds:DigestMethod Algorithm="{SHA256}"/><e:MGF Algorithm="{MGF}"/></x:EncryptionMethod><x:CipherData><x:CipherValue>{key}</x:CipherValue></x:CipherData></x:EncryptedKey></ds:KeyInfo><x:CipherData><x:CipherValue>{cipher}</x:CipherValue></x:CipherData></x:EncryptedData>"#
        ))
    }
}
