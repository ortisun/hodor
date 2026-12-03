//! JSON Web Encryption (RFC 7516) in the compact serialization, with the
//! algorithms of RFC 7518 that Hodor offers, over `aws-lc-rs`.
//!
//! The format is Hodor's own code; every primitive is a call into the
//! library. Reading refuses everything outside a short list with one
//! error, and once a header reads, every failure takes the same steps to
//! the tag. See `docs/architecture/contexts/keys.md`, "JSON Web
//! Encryption", and Decision 0096.

use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, ECDH_P256, UnparsedPublicKey};
use aws_lc_rs::cipher::{
    AES_128, AES_256, DecryptionContext, EncryptionContext, PaddedBlockDecryptingKey,
    PaddedBlockEncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::key_wrap::{self, AesKek, KeyWrap as _};
use aws_lc_rs::rsa::{
    OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OaepAlgorithm, OaepPrivateDecryptingKey,
    OaepPublicEncryptingKey, PrivateDecryptingKey, PublicEncryptingKey, PublicKeyComponents,
};
use aws_lc_rs::{constant_time, digest, hmac, rand};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::encryption::undecryptable;
use hodor_kernel::{
    ContentEncryption, DomainError, EncryptedObject, JsonWebEncryption, KeyManagement, PublicKey,
    RecipientKey, Secret,
};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// The largest object read: 64 kibibytes.
pub const MAX_OBJECT_BYTES: usize = 64 * 1024;
/// The largest protected header read, decoded.
const MAX_HEADER_BYTES: usize = 4096;
/// The longest `apu` or `apv`, decoded.
const MAX_PARTY_INFO_BYTES: usize = 256;
/// The longest `kid`.
const MAX_KEY_ID_LENGTH: usize = 128;
/// The shortest RSA modulus Hodor encrypts to, in bits.
const SHORTEST_RSA_MODULUS_BITS: usize = 2048;
/// The shortest and the longest RSA-encrypted content key read: a modulus
/// of 2048 to 8192 bits.
const RSA_ENCRYPTED_KEY_BYTES: std::ops::RangeInclusive<usize> = 256..=1024;
/// The members a header may hold. Any other refuses the object: `zip`,
/// `crit`, and every member that names or carries a key among them.
const HEADER_MEMBERS: [&str; 8] = ["alg", "enc", "kid", "typ", "cty", "epk", "apu", "apv"];

/// [`JsonWebEncryption`] over `aws-lc-rs`. See the module's documentation.
#[derive(Debug, Clone, Copy, Default)]
pub struct AwsLcEncryption;

fn recipient_unusable(reason: &'static str) -> DomainError {
    DomainError::invalid(
        "encryption.recipient_unusable",
        "the key cannot receive an object of this algorithm",
    )
    .with_detail(reason)
}

fn random(length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    // The operating system's random source does not fail on any platform
    // Hodor runs on; were it to, zeros would never pass the tag of an
    // object whose key was random.
    let _ = rand::fill(&mut bytes);
    bytes
}

fn decode(part: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(part).ok()
}

fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// An uncompressed point on P-256: `04`, then `x`, then `y`.
fn uncompressed_point(x: &[u8], y: &[u8]) -> Option<Vec<u8>> {
    if x.len() != 32 || y.len() != 32 {
        return None;
    }
    let mut point = Vec::with_capacity(65);
    point.push(4);
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    Some(point)
}

/// The Concat KDF of NIST SP 800-56A, section 5.8.1, with SHA-256, as RFC
/// 7518, section 4.6.2, writes its other information: the algorithm, the
/// two parties' information and the length of the key, each length as 32
/// bits, big-endian.
fn concat_kdf(
    shared: &[u8],
    algorithm: &str,
    party_u: &[u8],
    party_v: &[u8],
    key_length: usize,
) -> Vec<u8> {
    let length_of = |bytes: &[u8]| u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes();
    let mut other = Vec::new();
    for field in [algorithm.as_bytes(), party_u, party_v] {
        other.extend_from_slice(&length_of(field));
        other.extend_from_slice(field);
    }
    let bits = u32::try_from(key_length * 8).unwrap_or(u32::MAX);
    other.extend_from_slice(&bits.to_be_bytes());
    let mut key = Vec::with_capacity(key_length + 32);
    let mut counter: u32 = 1;
    while key.len() < key_length {
        let mut context = digest::Context::new(&digest::SHA256);
        context.update(&counter.to_be_bytes());
        context.update(shared);
        context.update(&other);
        key.extend_from_slice(context.finish().as_ref());
        counter += 1;
    }
    key.truncate(key_length);
    key
}

/// The key wrap of an agreement with key wrap, and the length of its key.
fn key_wrap_of(algorithm: KeyManagement) -> Option<(&'static key_wrap::AesBlockCipher, usize)> {
    match algorithm {
        KeyManagement::EcdhEsA128Kw => Some((&key_wrap::AES_128, 16)),
        KeyManagement::EcdhEsA256Kw => Some((&key_wrap::AES_256, 32)),
        KeyManagement::RsaOaep | KeyManagement::RsaOaep256 | KeyManagement::EcdhEs => None,
    }
}

const fn oaep_of(algorithm: KeyManagement) -> Option<&'static OaepAlgorithm> {
    match algorithm {
        KeyManagement::RsaOaep => Some(&OAEP_SHA1_MGF1SHA1),
        KeyManagement::RsaOaep256 => Some(&OAEP_SHA256_MGF1SHA256),
        KeyManagement::EcdhEs | KeyManagement::EcdhEsA128Kw | KeyManagement::EcdhEsA256Kw => None,
    }
}

/// What a recipient of an agreement derives from the shared secret: the
/// content key itself for `ECDH-ES`, the key that wraps it otherwise.
fn derived_key(
    algorithm: KeyManagement,
    content: ContentEncryption,
    shared: &[u8],
    party_u: &[u8],
    party_v: &[u8],
) -> Vec<u8> {
    match key_wrap_of(algorithm) {
        None => concat_kdf(
            shared,
            content.as_str(),
            party_u,
            party_v,
            content.key_length(),
        ),
        Some((_, length)) => concat_kdf(shared, algorithm.as_str(), party_u, party_v, length),
    }
}

/// The tag of AES-CBC with HMAC (RFC 7518, section 5.2.2.1): the first
/// half of the HMAC of the additional data, the initialization vector, the
/// ciphertext and the length of the additional data in bits.
fn cbc_tag(
    content: ContentEncryption,
    mac_key: &[u8],
    aad: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Vec<u8> {
    let algorithm = match content {
        ContentEncryption::A256CbcHs512 => hmac::HMAC_SHA512,
        _ => hmac::HMAC_SHA256,
    };
    let key = hmac::Key::new(algorithm, mac_key);
    let mut context = hmac::Context::with_key(&key);
    context.update(aad);
    context.update(iv);
    context.update(ciphertext);
    let bits = u64::try_from(aad.len())
        .unwrap_or(u64::MAX)
        .saturating_mul(8);
    context.update(&bits.to_be_bytes());
    let mut tag = context.sign().as_ref().to_vec();
    tag.truncate(content.tag_length());
    tag
}

fn gcm_key(content: ContentEncryption, key: &[u8]) -> Option<LessSafeKey> {
    let algorithm = match content {
        ContentEncryption::A128Gcm => &AES_128_GCM,
        ContentEncryption::A256Gcm => &AES_256_GCM,
        ContentEncryption::A128CbcHs256 | ContentEncryption::A256CbcHs512 => return None,
    };
    UnboundKey::new(algorithm, key).ok().map(LessSafeKey::new)
}

fn cbc_cipher(content: ContentEncryption) -> &'static aws_lc_rs::cipher::Algorithm {
    match content {
        ContentEncryption::A256CbcHs512 => &AES_256,
        _ => &AES_128,
    }
}

/// Encrypts `plaintext` with the content key: the ciphertext and the tag.
fn seal_content(
    content: ContentEncryption,
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Option<(Vec<u8>, Vec<u8>)> {
    match content {
        ContentEncryption::A128Gcm | ContentEncryption::A256Gcm => {
            let sealing = gcm_key(content, key)?;
            let nonce = Nonce::try_assume_unique_for_key(iv).ok()?;
            let mut in_out = plaintext.to_vec();
            let tag = sealing
                .seal_in_place_separate_tag(nonce, Aad::from(aad), &mut in_out)
                .ok()?;
            Some((in_out, tag.as_ref().to_vec()))
        }
        ContentEncryption::A128CbcHs256 | ContentEncryption::A256CbcHs512 => {
            let half = content.key_length() / 2;
            let (mac_key, cipher_key) = key.split_at(half);
            let cipher = UnboundCipherKey::new(cbc_cipher(content), cipher_key).ok()?;
            let encrypting = PaddedBlockEncryptingKey::cbc_pkcs7(cipher).ok()?;
            let context = EncryptionContext::Iv128(FixedLength::<16>::try_from(iv).ok()?);
            let mut in_out = plaintext.to_vec();
            encrypting.less_safe_encrypt(&mut in_out, context).ok()?;
            let tag = cbc_tag(content, mac_key, aad, iv, &in_out);
            Some((in_out, tag))
        }
    }
}

/// Decrypts the content with the content key; `None` when the tag does not
/// match, or, only after it matched, the padding does not read.
fn open_content(object: &EncryptedObject, key: &[u8]) -> Option<Vec<u8>> {
    let content = object.content_encryption;
    let aad = object.protected.as_bytes();
    match content {
        ContentEncryption::A128Gcm | ContentEncryption::A256Gcm => {
            let opening = gcm_key(content, key)?;
            let nonce = Nonce::try_assume_unique_for_key(&object.iv).ok()?;
            let mut in_out = object.ciphertext.clone();
            in_out.extend_from_slice(&object.tag);
            let plaintext = opening
                .open_in_place(nonce, Aad::from(aad), &mut in_out)
                .ok()?;
            Some(plaintext.to_vec())
        }
        ContentEncryption::A128CbcHs256 | ContentEncryption::A256CbcHs512 => {
            let half = content.key_length() / 2;
            let (mac_key, cipher_key) = key.split_at(half);
            let expected = cbc_tag(content, mac_key, aad, &object.iv, &object.ciphertext);
            // The tag first, in constant time: a padding is only ever read
            // with the right key, so it can tell nothing.
            constant_time::verify_slices_are_equal(&expected, &object.tag).ok()?;
            let cipher = UnboundCipherKey::new(cbc_cipher(content), cipher_key).ok()?;
            let decrypting = PaddedBlockDecryptingKey::cbc_pkcs7(cipher).ok()?;
            let iv = FixedLength::<16>::try_from(object.iv.as_slice()).ok()?;
            let mut in_out = object.ciphertext.clone();
            let plaintext = decrypting
                .decrypt(&mut in_out, DecryptionContext::Iv128(iv))
                .ok()?;
            Some(plaintext.to_vec())
        }
    }
}

/// Recovers the content key of `object` with an RSA private key in PKCS#8:
/// `None` when it does not decrypt, or `object` is not of RSA-OAEP.
#[must_use]
pub fn recover_with_rsa(pkcs8: &[u8], object: &EncryptedObject) -> Option<Secret<Vec<u8>>> {
    let algorithm = oaep_of(object.key_management)?;
    let key = PrivateDecryptingKey::from_pkcs8(pkcs8).ok()?;
    let key = OaepPrivateDecryptingKey::new(key).ok()?;
    let mut output = vec![0; key.min_output_size()];
    let recovered = key
        .decrypt(algorithm, &object.encrypted_key, &mut output, None)
        .ok()?
        .to_vec();
    output.fill(0);
    Some(Secret::new(recovered))
}

/// The base point of P-256, uncompressed (SEC 2, section 2.4.2): a point
/// sure to be on the curve.
const P256_BASE_POINT: [u8; 65] = [
    0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
    0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
    0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
    0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51,
    0xf5,
];

/// Recovers the shared secret of `object` with a private key on P-256:
/// `None` when the ephemeral key is not a point on the curve, or `object`
/// is not of an agreement. A point off the curve is refused before any
/// multiplication; an agreement with the base point is made in its place,
/// so that it takes as long as one on the curve.
#[must_use]
pub fn recover_with_p256(
    key: &agreement::PrivateKey,
    object: &EncryptedObject,
) -> Option<Secret<Vec<u8>>> {
    let point = match &object.ephemeral_key {
        Some(PublicKey::P256 { x, y }) if object.key_management.is_agreement() => {
            uncompressed_point(x, y)
        }
        _ => None,
    };
    let agree = |point: &[u8]| {
        agreement::agree(
            key,
            UnparsedPublicKey::new(&ECDH_P256, point),
            (),
            |shared| Ok(Secret::new(shared.to_vec())),
        )
        .ok()
    };
    let shared = point.as_deref().and_then(agree);
    if shared.is_none() {
        let _ = agree(&P256_BASE_POINT);
    }
    shared
}

fn read_text(header: &Map<String, Value>, member: &str) -> Result<Option<String>, ()> {
    match header.get(member) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(()),
    }
}

fn read_ephemeral(value: &Value) -> Result<PublicKey, ()> {
    let Value::Object(key) = value else {
        return Err(());
    };
    if key.contains_key("d") {
        return Err(());
    }
    if key.get("kty").and_then(Value::as_str) != Some("EC")
        || key.get("crv").and_then(Value::as_str) != Some("P-256")
    {
        return Err(());
    }
    let coordinate = |member: &str| {
        key.get(member)
            .and_then(Value::as_str)
            .and_then(decode)
            .filter(|bytes| bytes.len() == 32)
            .ok_or(())
    };
    Ok(PublicKey::P256 {
        x: coordinate("x")?,
        y: coordinate("y")?,
    })
}

fn read_party(header: &Map<String, Value>, member: &str) -> Result<Vec<u8>, ()> {
    match read_text(header, member)? {
        None => Ok(Vec::new()),
        Some(text) => decode(&text)
            .filter(|bytes| bytes.len() <= MAX_PARTY_INFO_BYTES)
            .ok_or(()),
    }
}

/// A JSON value that refuses a member named twice in any object, at any
/// depth: a header `{"alg":"RSA-OAEP-256","alg":"dir"}` would read as one
/// algorithm here and as the other in a library that keeps the first.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON value with no member named twice")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(Strict(value)) = sequence.next_element()? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(name) = map.next_key::<String>()? {
            if object.contains_key(&name) {
                return Err(de::Error::custom("a member is named twice"));
            }
            let Strict(value) = map.next_value()?;
            object.insert(name, value);
        }
        Ok(Value::Object(object))
    }
}

/// Reads an object, or says nothing of why it does not read.
fn read_object(compact: &str) -> Result<EncryptedObject, ()> {
    if compact.len() > MAX_OBJECT_BYTES {
        return Err(());
    }
    let parts: Vec<&str> = compact.split('.').collect();
    let [protected, encrypted_key, iv, ciphertext, tag] = parts.as_slice() else {
        return Err(());
    };
    let header_bytes = decode(protected).ok_or(())?;
    if header_bytes.is_empty() || header_bytes.len() > MAX_HEADER_BYTES {
        return Err(());
    }
    let Ok(Strict(Value::Object(header))) = serde_json::from_slice::<Strict>(&header_bytes) else {
        return Err(());
    };
    if header
        .keys()
        .any(|member| !HEADER_MEMBERS.contains(&member.as_str()))
    {
        return Err(());
    }
    let key_management = read_text(&header, "alg")?
        .and_then(|name| KeyManagement::from_name(&name))
        .ok_or(())?;
    let content_encryption = read_text(&header, "enc")?
        .and_then(|name| ContentEncryption::from_name(&name))
        .ok_or(())?;
    let key_id = read_text(&header, "kid")?;
    if key_id.as_deref().is_some_and(|kid| {
        kid.is_empty()
            || kid.chars().count() > MAX_KEY_ID_LENGTH
            || !kid.bytes().all(|byte| byte.is_ascii_graphic())
    }) {
        return Err(());
    }
    read_text(&header, "typ")?;
    let content_type = read_text(&header, "cty")?;
    let agreement = key_management.is_agreement();
    let ephemeral_key = match (header.get("epk"), agreement) {
        (Some(value), true) => Some(read_ephemeral(value)?),
        (None, false) => None,
        _ => return Err(()),
    };
    if !agreement && (header.contains_key("apu") || header.contains_key("apv")) {
        return Err(());
    }
    let party_u = read_party(&header, "apu")?;
    let party_v = read_party(&header, "apv")?;

    let encrypted_key = decode(encrypted_key).ok_or(())?;
    let fits = match key_management {
        KeyManagement::RsaOaep | KeyManagement::RsaOaep256 => {
            RSA_ENCRYPTED_KEY_BYTES.contains(&encrypted_key.len())
        }
        KeyManagement::EcdhEs => encrypted_key.is_empty(),
        KeyManagement::EcdhEsA128Kw | KeyManagement::EcdhEsA256Kw => {
            encrypted_key.len() == content_encryption.key_length() + 8
        }
    };
    let iv = decode(iv).ok_or(())?;
    let ciphertext = decode(ciphertext).ok_or(())?;
    let tag = decode(tag).ok_or(())?;
    let cbc = matches!(
        content_encryption,
        ContentEncryption::A128CbcHs256 | ContentEncryption::A256CbcHs512
    );
    if !fits
        || iv.len() != content_encryption.iv_length()
        || tag.len() != content_encryption.tag_length()
        || (cbc && (ciphertext.is_empty() || ciphertext.len() % 16 != 0))
    {
        return Err(());
    }
    Ok(EncryptedObject {
        protected: (*protected).to_owned(),
        key_management,
        content_encryption,
        key_id,
        content_type,
        encrypted_key,
        ephemeral_key,
        party_u,
        party_v,
        iv,
        ciphertext,
        tag,
    })
}

/// The content key of `object`, from what was recovered: always a key of
/// the right length, random when anything failed, so that every failure
/// ends at the tag.
fn content_key(object: &EncryptedObject, recovered: Option<&Secret<Vec<u8>>>) -> Vec<u8> {
    let length = object.content_encryption.key_length();
    match object.key_management {
        KeyManagement::RsaOaep | KeyManagement::RsaOaep256 => recovered
            .map(|key| key.expose().clone())
            .filter(|key| key.len() == length)
            .unwrap_or_else(|| random(length)),
        KeyManagement::EcdhEs | KeyManagement::EcdhEsA128Kw | KeyManagement::EcdhEsA256Kw => {
            let shared = recovered
                .map(|shared| shared.expose().clone())
                .filter(|shared| shared.len() == 32)
                .unwrap_or_else(|| random(32));
            let derived = derived_key(
                object.key_management,
                object.content_encryption,
                &shared,
                &object.party_u,
                &object.party_v,
            );
            let Some((cipher, _)) = key_wrap_of(object.key_management) else {
                return derived;
            };
            let mut output = vec![0; object.encrypted_key.len()];
            let unwrapped = AesKek::new(cipher, &derived)
                .ok()
                .and_then(|kek| kek.unwrap(&object.encrypted_key, &mut output).ok())
                .map(|key| key.to_vec())
                .filter(|key| key.len() == length);
            unwrapped.unwrap_or_else(|| random(length))
        }
    }
}

/// The header Hodor writes, its members in order.
fn header_of(
    key_management: KeyManagement,
    content: ContentEncryption,
    key_id: Option<&str>,
    content_type: Option<&str>,
    ephemeral: Option<(&[u8], &[u8])>,
) -> String {
    let text = |value: &str| Value::String(value.to_owned()).to_string();
    let mut header = format!(
        "{{\"alg\":{},\"enc\":{}",
        text(key_management.as_str()),
        text(content.as_str())
    );
    if let Some(kid) = key_id {
        header.push_str(&format!(",\"kid\":{}", text(kid)));
    }
    if let Some(content_type) = content_type {
        header.push_str(&format!(",\"cty\":{}", text(content_type)));
    }
    if let Some((x, y)) = ephemeral {
        header.push_str(&format!(
            ",\"epk\":{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{}\",\"y\":\"{}\"}}",
            encode(x),
            encode(y)
        ));
    }
    header.push('}');
    header
}

fn rsa_bits(modulus: &[u8]) -> usize {
    let mut significant = modulus.iter().skip_while(|byte| **byte == 0);
    significant.next().map_or(0, |first| {
        significant.count() * 8 + (8 - first.leading_zeros() as usize)
    })
}

impl JsonWebEncryption for AwsLcEncryption {
    fn encrypt(
        &self,
        plaintext: &[u8],
        recipient: &RecipientKey,
        key_management: KeyManagement,
        content: ContentEncryption,
        content_type: Option<&str>,
    ) -> Result<String, DomainError> {
        if !key_management.fits(&recipient.key) {
            return Err(recipient_unusable("the key is not of the algorithm's kind"));
        }
        let key_id = recipient.key_id.as_deref();
        let (header, content_key, encrypted_key) = match &recipient.key {
            PublicKey::Rsa { modulus, exponent } => {
                if rsa_bits(modulus) < SHORTEST_RSA_MODULUS_BITS {
                    return Err(recipient_unusable("the RSA key is shorter than 2048 bits"));
                }
                let strip = |bytes: &[u8]| -> Vec<u8> {
                    bytes
                        .iter()
                        .copied()
                        .skip_while(|byte| *byte == 0)
                        .collect()
                };
                let components = PublicKeyComponents {
                    n: strip(modulus),
                    e: strip(exponent),
                };
                let public: PublicEncryptingKey = components
                    .try_into()
                    .map_err(|_| recipient_unusable("the RSA key does not read"))?;
                let public = OaepPublicEncryptingKey::new(public)
                    .map_err(|_| recipient_unusable("the RSA key does not read"))?;
                let algorithm = oaep_of(key_management)
                    .ok_or_else(|| recipient_unusable("the key is not of the algorithm's kind"))?;
                let content_key = random(content.key_length());
                let mut output = vec![0; public.ciphertext_size()];
                let encrypted = public
                    .encrypt(algorithm, &content_key, &mut output, None)
                    .map_err(|_| recipient_unusable("the RSA key does not encrypt"))?
                    .to_vec();
                let header = header_of(key_management, content, key_id, content_type, None);
                (header, content_key, encrypted)
            }
            PublicKey::P256 { x, y } => {
                let point = uncompressed_point(x, y)
                    .ok_or_else(|| recipient_unusable("the point is not on P-256"))?;
                let ephemeral = agreement::PrivateKey::generate(&ECDH_P256)
                    .map_err(|_| recipient_unusable("no ephemeral key could be made"))?;
                let ephemeral_public = ephemeral
                    .compute_public_key()
                    .map_err(|_| recipient_unusable("no ephemeral key could be made"))?;
                let shared = agreement::agree(
                    &ephemeral,
                    UnparsedPublicKey::new(&ECDH_P256, point),
                    (),
                    |shared| Ok(shared.to_vec()),
                )
                .map_err(|()| recipient_unusable("the point is not on P-256"))?;
                let derived = derived_key(key_management, content, &shared, &[], &[]);
                let (content_key, encrypted) = match key_wrap_of(key_management) {
                    None => (derived, Vec::new()),
                    Some((cipher, _)) => {
                        let content_key = random(content.key_length());
                        let mut output = vec![0; content_key.len() + 8];
                        let wrapped = AesKek::new(cipher, &derived)
                            .and_then(|kek| kek.wrap(&content_key, &mut output).map(|w| w.to_vec()))
                            .map_err(|_| recipient_unusable("the content key does not wrap"))?;
                        (content_key, wrapped)
                    }
                };
                let public = ephemeral_public.as_ref();
                let header = header_of(
                    key_management,
                    content,
                    key_id,
                    content_type,
                    Some((&public[1..33], &public[33..65])),
                );
                (header, content_key, encrypted)
            }
            PublicKey::Ed25519 { .. } => {
                return Err(recipient_unusable("the key is not of the algorithm's kind"));
            }
        };
        let protected = encode(header.as_bytes());
        let iv = random(content.iv_length());
        let (ciphertext, tag) =
            seal_content(content, &content_key, &iv, protected.as_bytes(), plaintext).ok_or_else(
                || DomainError::internal("encryption.failed", "the content could not be encrypted"),
            )?;
        Ok(format!(
            "{protected}.{}.{}.{}.{}",
            encode(&encrypted_key),
            encode(&iv),
            encode(&ciphertext),
            encode(&tag)
        ))
    }

    fn read(&self, compact: &str) -> Result<EncryptedObject, DomainError> {
        read_object(compact).map_err(|()| undecryptable())
    }

    fn open(
        &self,
        object: &EncryptedObject,
        recovered: Option<&Secret<Vec<u8>>>,
    ) -> Result<Secret<Vec<u8>>, DomainError> {
        let key = content_key(object, recovered);
        let opened = open_content(object, &key);
        opened.map(Secret::new).ok_or_else(undecryptable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_concat_kdf_gives_the_key_of_rfc_7518_appendix_c() {
        // RFC 7518, appendix C: the shared secret Z, `A128GCM`, "Alice" and
        // "Bob", and the derived key.
        let shared = [
            158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49,
            110, 163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196,
        ];
        let key = concat_kdf(&shared, "A128GCM", b"Alice", b"Bob", 16);
        assert_eq!(
            key,
            [
                86, 170, 141, 234, 248, 35, 109, 32, 92, 34, 40, 205, 113, 167, 16, 26
            ]
        );
    }

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("two digits");
                u8::from_str_radix(pair, 16).expect("a byte")
            })
            .collect()
    }

    // RFC 7518, appendix B: the same plaintext, initialization vector and
    // additional data for both.
    const P: &str = "41 20 63 69 70 68 65 72 20 73 79 73 74 65 6d 20 6d 75 73 74 20 6e 6f 74 20 62 65 20 72 65 71 75
        69 72 65 64 20 74 6f 20 62 65 20 73 65 63 72 65 74 2c 20 61 6e 64 20 69 74 20 6d 75 73 74 20 62
        65 20 61 62 6c 65 20 74 6f 20 66 61 6c 6c 20 69 6e 74 6f 20 74 68 65 20 68 61 6e 64 73 20 6f 66
        20 74 68 65 20 65 6e 65 6d 79 20 77 69 74 68 6f 75 74 20 69 6e 63 6f 6e 76 65 6e 69 65 6e 63 65";
    const IV: &str = "1a f3 8c 2d c2 b9 6f fd d8 66 94 09 23 41 bc 04";
    const A: &str = "54 68 65 20 73 65 63 6f 6e 64 20 70 72 69 6e 63 69 70 6c 65 20 6f 66 20 41 75 67 75 73 74 65 20
        4b 65 72 63 6b 68 6f 66 66 73";

    fn check_appendix_b(content: ContentEncryption, key: &str, ciphertext: &str, tag: &str) {
        let (key, plaintext, iv, aad) = (hex(key), hex(P), hex(IV), hex(A));
        let sealed = seal_content(content, &key, &iv, &aad, &plaintext).expect("sealed");
        assert_eq!(sealed.0, hex(ciphertext));
        assert_eq!(sealed.1, hex(tag));
        let mut tampered = sealed.1.clone();
        tampered[0] ^= 1;
        let check = |tag: &[u8]| {
            let expected = cbc_tag(content, &key[..key.len() / 2], &aad, &iv, &sealed.0);
            constant_time::verify_slices_are_equal(&expected, tag).is_ok()
        };
        assert!(check(&sealed.1));
        assert!(!check(&tampered));
    }

    #[test]
    fn aes_128_cbc_with_hmac_sha_256_gives_rfc_7518_appendix_b_1() {
        check_appendix_b(
            ContentEncryption::A128CbcHs256,
            "00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f",
            "c8 0e df a3 2d df 39 d5 ef 00 c0 b4 68 83 42 79 a2 e4 6a 1b 80 49 f7 92 f7 6b fe 54 b9 03 a9 c9
             a9 4a c9 b4 7a d2 65 5c 5f 10 f9 ae f7 14 27 e2 fc 6f 9b 3f 39 9a 22 14 89 f1 63 62 c7 03 23 36
             09 d4 5a c6 98 64 e3 32 1c f8 29 35 ac 40 96 c8 6e 13 33 14 c5 40 19 e8 ca 79 80 df a4 b9 cf 1b
             38 4c 48 6f 3a 54 c5 10 78 15 8e e5 d7 9d e5 9f bd 34 d8 48 b3 d6 95 50 a6 76 46 34 44 27 ad e5
             4b 88 51 ff b5 98 f7 f8 00 74 b9 47 3c 82 e2 db",
            "65 2c 3f a3 6b 0a 7c 5b 32 19 fa b3 a3 0b c1 c4",
        );
    }

    #[test]
    fn aes_256_cbc_with_hmac_sha_512_gives_rfc_7518_appendix_b_3() {
        check_appendix_b(
            ContentEncryption::A256CbcHs512,
            "00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f
             20 21 22 23 24 25 26 27 28 29 2a 2b 2c 2d 2e 2f 30 31 32 33 34 35 36 37 38 39 3a 3b 3c 3d 3e 3f",
            "4a ff aa ad b7 8c 31 c5 da 4b 1b 59 0d 10 ff bd 3d d8 d5 d3 02 42 35 26 91 2d a0 37 ec bc c7 bd
             82 2c 30 1d d6 7c 37 3b cc b5 84 ad 3e 92 79 c2 e6 d1 2a 13 74 b7 7f 07 75 53 df 82 94 10 44 6b
             36 eb d9 70 66 29 6a e6 42 7e a7 5c 2e 08 46 a1 1a 09 cc f5 37 0d c8 0b fe cb ad 28 c7 3f 09 b3
             a3 b7 5e 66 2a 25 94 41 0a e4 96 b2 e2 e6 60 9e 31 e6 e0 2c c8 37 f0 53 d2 1f 37 ff 4f 51 95 0b
             be 26 38 d0 9d d7 a4 93 09 30 80 6d 07 03 b1 f6",
            "4d d3 b4 c0 88 a7 f4 5c 21 68 39 64 5b 20 12 bf 2e 62 69 a8 c5 6a 81 6d bc 1b 26 77 61 95 5b c5",
        );
    }

    #[test]
    fn a_member_named_twice_does_not_read() {
        assert!(serde_json::from_str::<Strict>(r#"{"alg":"ECDH-ES","alg":"dir"}"#).is_err());
        assert!(serde_json::from_str::<Strict>(r#"{"epk":{"x":"a","x":"b"}}"#).is_err());
        assert!(serde_json::from_str::<Strict>(r#"{"alg":"ECDH-ES","epk":{"x":"a"}}"#).is_ok());
    }
}
