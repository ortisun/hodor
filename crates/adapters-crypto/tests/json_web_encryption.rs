//! The JSON Web Encryption layer: the examples of RFC 7520 and RFC 7516 it
//! must read and those it must refuse, a corpus of malformed objects each
//! refused with the same error, the time of the failures after the header,
//! and `josekit`, a library written apart from Hodor on the RustCrypto
//! implementations, opening what Hodor encrypts and encrypting what Hodor
//! opens.

mod vectors;

use aws_lc_rs::agreement::{self, ECDH_P256};
use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rsa::{
    KeySize, OAEP_SHA256_MGF1SHA256, OaepPublicEncryptingKey, PrivateDecryptingKey,
};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, RsaKeyPair,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_adapters_crypto::{
    AwsLcEncryption, MAX_OBJECT_BYTES, recover_with_p256, recover_with_rsa,
};
use hodor_kernel::encryption::UNDECRYPTABLE;
use hodor_kernel::{
    ContentEncryption, DomainError, EncryptedObject, JsonWebEncryption, KeyManagement, PublicKey,
    RecipientKey, Secret,
};
use josekit::jwe::{self, JweHeader};
use josekit::jwk::Jwk;
use serde_json::{Map, Value, json};
use std::time::{Duration, Instant};
use vectors::*;

const LAYER: AwsLcEncryption = AwsLcEncryption;

fn decode(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text).expect("base64url")
}

fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

// A few lines of DER, to write the RSA keys of the examples, given as
// their numbers, as PKCS#8.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = content.len();
    if length < 0x80 {
        out.push(u8::try_from(length).expect("short"));
    } else {
        let bytes: Vec<u8> = length
            .to_be_bytes()
            .into_iter()
            .skip_while(|byte| *byte == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).expect("a few bytes"));
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

fn integer(magnitude: &[u8]) -> Vec<u8> {
    let mut bytes: Vec<u8> = magnitude
        .iter()
        .copied()
        .skip_while(|byte| *byte == 0)
        .collect();
    if bytes.first().is_none_or(|first| first & 0x80 != 0) {
        bytes.insert(0, 0);
    }
    der(0x02, &bytes)
}

fn rsa_pkcs8(numbers: [&str; 8]) -> Vec<u8> {
    let mut private = integer(&[0]);
    for number in numbers {
        private.extend(integer(&decode(number)));
    }
    let private = der(0x30, &private);
    // rsaEncryption, 1.2.840.113549.1.1.1, with its NULL parameters.
    let mut algorithm = der(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
    );
    algorithm.extend(der(0x05, &[]));
    let mut info = integer(&[0]);
    info.extend(der(0x30, &algorithm));
    info.extend(der(0x04, &private));
    der(0x30, &info)
}

fn rfc_7520_rsa_key() -> Vec<u8> {
    rsa_pkcs8([
        RSA_OAEP_KEY_N,
        RSA_OAEP_KEY_E,
        RSA_OAEP_KEY_D,
        RSA_OAEP_KEY_P,
        RSA_OAEP_KEY_Q,
        RSA_OAEP_KEY_DP,
        RSA_OAEP_KEY_DQ,
        RSA_OAEP_KEY_QI,
    ])
}

fn rfc_7516_rsa_key() -> Vec<u8> {
    rsa_pkcs8([
        RFC7516_KEY_N,
        RFC7516_KEY_E,
        RFC7516_KEY_D,
        RFC7516_KEY_P,
        RFC7516_KEY_Q,
        RFC7516_KEY_DP,
        RFC7516_KEY_DQ,
        RFC7516_KEY_QI,
    ])
}

fn rfc_7520_p256_key() -> agreement::PrivateKey {
    agreement::PrivateKey::from_private_key(&ECDH_P256, &decode(EC_KEY_D)).expect("the key")
}

/// A recipient's private key, as a tenant's would be in the provider.
enum Private {
    Rsa(Vec<u8>),
    P256(agreement::PrivateKey),
}

impl Private {
    fn recover(&self, object: &EncryptedObject) -> Option<Secret<Vec<u8>>> {
        match self {
            Self::Rsa(pkcs8) => recover_with_rsa(pkcs8, object),
            Self::P256(key) => recover_with_p256(key, object),
        }
    }

    fn open(&self, compact: &str) -> Result<Vec<u8>, DomainError> {
        let object = LAYER.read(compact)?;
        let recovered = self.recover(&object);
        LAYER
            .open(&object, recovered.as_ref())
            .map(|plaintext| plaintext.expose().clone())
    }
}

impl Private {
    /// A content key encrypted to this RSA key with RSA-OAEP-256, as a
    /// sender would, whatever its length.
    fn encrypt_content_key(&self, content_key: &[u8]) -> Vec<u8> {
        let Self::Rsa(pkcs8) = self else {
            panic!("an RSA key")
        };
        let private = PrivateDecryptingKey::from_pkcs8(pkcs8).expect("the key");
        let public = OaepPublicEncryptingKey::new(private.public_key()).expect("the key");
        let mut output = vec![0; public.ciphertext_size()];
        public
            .encrypt(&OAEP_SHA256_MGF1SHA256, content_key, &mut output, None)
            .expect("encrypted")
            .to_vec()
    }
}

/// A fresh RSA key of 2048 bits: its PKCS#8 and its public numbers.
fn rsa_key() -> (Vec<u8>, PublicKey) {
    let pair = RsaKeyPair::generate(KeySize::Rsa2048).expect("an RSA key");
    let pkcs8 = pair.as_der().expect("written").as_ref().to_vec();
    let public = pair.public_key();
    let public = PublicKey::Rsa {
        modulus: public.modulus().big_endian_without_leading_zero().to_vec(),
        exponent: public.exponent().big_endian_without_leading_zero().to_vec(),
    };
    (pkcs8, public)
}

/// A fresh key on P-256: its PKCS#8 and its point.
fn p256_key() -> (Vec<u8>, PublicKey) {
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("a key");
    let pkcs8 = pair.to_pkcs8v1().expect("written").as_ref().to_vec();
    let point = pair.public_key().as_ref();
    let public = PublicKey::P256 {
        x: point[1..33].to_vec(),
        y: point[33..65].to_vec(),
    };
    (pkcs8, public)
}

fn p256_private(pkcs8: &[u8]) -> agreement::PrivateKey {
    agreement::PrivateKey::from_private_key_der(&ECDH_P256, pkcs8).expect("the key")
}

fn assert_undecryptable(result: Result<impl std::fmt::Debug, DomainError>, case: &str) {
    match result {
        Ok(value) => panic!("{case}: read and opened as {value:?}"),
        Err(error) => {
            assert_eq!(error.code(), UNDECRYPTABLE, "{case}");
            assert_eq!(
                error.message(),
                "the encrypted object does not decrypt",
                "{case}"
            );
        }
    }
}

// The examples.

#[test]
fn rfc_7520_section_5_2_rsa_oaep_with_a256gcm_opens() {
    let key = Private::Rsa(rfc_7520_rsa_key());
    let object = LAYER.read(RSA_OAEP_A256GCM).expect("the header reads");
    assert_eq!(object.key_management, KeyManagement::RsaOaep);
    assert_eq!(object.content_encryption, ContentEncryption::A256Gcm);
    assert_eq!(object.key_id.as_deref(), Some(RSA_OAEP_KEY_KID));
    let plaintext = key.open(RSA_OAEP_A256GCM).expect("opens");
    assert_eq!(plaintext, PLAINTEXT.as_bytes());
}

#[test]
fn rfc_7520_section_5_5_ecdh_es_with_a128cbc_hs256_opens() {
    let key = rfc_7520_p256_key();
    let point = key.compute_public_key().expect("its point");
    assert_eq!(&point.as_ref()[1..33], decode(EC_KEY_X).as_slice());
    assert_eq!(&point.as_ref()[33..65], decode(EC_KEY_Y).as_slice());
    let object = LAYER.read(ECDH_ES_A128CBC_HS256).expect("the header reads");
    assert_eq!(object.key_management, KeyManagement::EcdhEs);
    assert_eq!(object.content_encryption, ContentEncryption::A128CbcHs256);
    assert_eq!(object.key_id.as_deref(), Some(EC_KEY_KID));
    let plaintext = Private::P256(key)
        .open(ECDH_ES_A128CBC_HS256)
        .expect("opens");
    assert_eq!(plaintext, PLAINTEXT.as_bytes());
}

#[test]
fn rfc_7516_appendix_a_1_rsa_oaep_with_a256gcm_opens() {
    let plaintext = Private::Rsa(rfc_7516_rsa_key())
        .open(RFC7516_RSA_OAEP_A256GCM)
        .expect("opens");
    assert_eq!(plaintext, RFC7516_PLAINTEXT.as_bytes());
}

#[test]
fn the_examples_of_algorithms_hodor_refuses_do_not_read() {
    for (case, compact) in [
        ("5.1, RSA1_5", RSA1_5_A128CBC_HS256),
        ("5.3, PBES2", PBES2_A128CBC_HS256),
        ("5.4, ECDH-ES+A128KW on P-384", ECDH_ES_A128KW_P384),
        ("5.6, dir", DIR_A128GCM),
        ("5.7, A256GCMKW", A256GCMKW_A128CBC_HS256),
        ("5.8, A128KW", A128KW_A128GCM),
        ("5.9, A128KW with zip", A128KW_ZIP_A128GCM),
    ] {
        assert_undecryptable(LAYER.read(compact), case);
    }
}

// The corpus.

fn header_of(compact: &str) -> Map<String, Value> {
    let header = compact.split('.').next().expect("a header");
    serde_json::from_slice(&decode(header)).expect("a header of JSON")
}

/// `compact` with its header written anew, as `change` leaves it.
fn with_header(compact: &str, change: impl FnOnce(&mut Map<String, Value>)) -> String {
    let mut header = header_of(compact);
    change(&mut header);
    with_raw_header(compact, &serde_json::to_vec(&header).expect("JSON"))
}

fn with_raw_header(compact: &str, header: &[u8]) -> String {
    let rest: Vec<&str> = compact.split('.').skip(1).collect();
    format!("{}.{}", encode(header), rest.join("."))
}

/// `compact` with its part `index` replaced.
fn with_part(compact: &str, index: usize, part: &str) -> String {
    let mut parts: Vec<String> = compact.split('.').map(str::to_owned).collect();
    parts[index] = part.to_owned();
    parts.join(".")
}

/// `compact` with one bit of part `index` flipped.
fn flipped(compact: &str, index: usize, byte: usize) -> String {
    let part = compact.split('.').nth(index).expect("the part");
    let mut bytes = decode(part);
    bytes[byte] ^= 1;
    with_part(compact, index, &encode(&bytes))
}

fn recipient(key: &PublicKey) -> RecipientKey {
    RecipientKey {
        key_id: Some("key-1".to_owned()),
        key: key.clone(),
    }
}

/// Mutations every one of which must be refused when read, whatever the key.
fn malformed_headers(rsa: &str, agreement: &str, wrapped: &str) -> Vec<(String, String)> {
    let mut corpus: Vec<(String, String)> = Vec::new();
    let mut add = |case: &str, compact: String| corpus.push((case.to_owned(), compact));
    let parts: Vec<&str> = agreement.split('.').collect();
    add("empty", String::new());
    add("four parts", parts[..4].join("."));
    add("six parts", format!("{agreement}."));
    add(
        "the JSON serialization",
        json!({"protected": parts[0], "iv": parts[2]}).to_string(),
    );
    add("padding", format!("{}=", agreement));
    add(
        "standard base64, +",
        with_part(agreement, 2, &format!("+{}", &parts[2][1..])),
    );
    add(
        "standard base64, /",
        with_part(agreement, 2, &format!("/{}", &parts[2][1..])),
    );
    add("whitespace", format!(" {agreement}"));
    add(
        "a header that is not base64url",
        with_part(agreement, 0, "eyJ*"),
    );
    add(
        "a header that is not JSON",
        with_raw_header(agreement, b"{\"alg\":"),
    );
    add(
        "a header that is an array",
        with_raw_header(agreement, b"[\"ECDH-ES\"]"),
    );
    add("an empty header", with_raw_header(agreement, b""));
    add(
        "a header of a string",
        with_raw_header(agreement, b"\"ECDH-ES\""),
    );
    add(
        "a header too long",
        with_header(agreement, |h| {
            h.insert("typ".into(), json!("x".repeat(5000)));
        }),
    );
    add(
        "a header not of UTF-8",
        with_raw_header(agreement, b"{\"alg\":\"\xff\"}"),
    );
    add(
        "alg twice",
        with_raw_header(agreement, &{
            let mut raw = serde_json::to_vec(&header_of(agreement)).expect("JSON");
            raw.pop();
            raw.extend_from_slice(b",\"alg\":\"dir\"}");
            raw
        }),
    );
    for (name, value) in [
        ("alg", None),
        ("alg", Some(json!("RSA1_5"))),
        ("alg", Some(json!("dir"))),
        ("alg", Some(json!("none"))),
        ("alg", Some(json!("A128KW"))),
        ("alg", Some(json!("A256GCMKW"))),
        ("alg", Some(json!("PBES2-HS256+A128KW"))),
        ("alg", Some(json!("ECDH-ES+A192KW"))),
        ("alg", Some(json!("RSA-OAEP-384"))),
        ("alg", Some(json!("ecdh-es"))),
        ("alg", Some(json!("ECDH-ES "))),
        ("alg", Some(json!(["ECDH-ES"]))),
        ("alg", Some(json!(1))),
        ("enc", None),
        ("enc", Some(json!("A192GCM"))),
        ("enc", Some(json!("A192CBC-HS384"))),
        ("enc", Some(json!("a128cbc-hs256"))),
        ("enc", Some(json!(null))),
        ("zip", Some(json!("DEF"))),
        ("crit", Some(json!(["exp"]))),
        ("jku", Some(json!("https://attacker.example/keys"))),
        ("jwk", Some(json!({"kty": "EC"}))),
        ("x5u", Some(json!("https://attacker.example/certificate"))),
        ("x5c", Some(json!(["MIIB"]))),
        ("x5t", Some(json!("AAAA"))),
        ("x5t#S256", Some(json!("AAAA"))),
        ("p2s", Some(json!("AAAA"))),
        ("p2c", Some(json!(1000))),
        ("iv", Some(json!("AAAA"))),
        ("tag", Some(json!("AAAA"))),
        ("Alg", Some(json!("ECDH-ES"))),
        ("unknown", Some(json!(true))),
        ("kid", Some(json!(""))),
        ("kid", Some(json!(7))),
        ("kid", Some(json!("a key"))),
        ("kid", Some(json!("a\u{0}key"))),
        ("kid", Some(json!("k".repeat(129)))),
        ("typ", Some(json!(1))),
        ("cty", Some(json!({"type": "JWT"}))),
        ("epk", None),
        ("epk", Some(json!("AAAA"))),
        ("apu", Some(json!(encode(&[0; 257])))),
        ("apu", Some(json!("not base64url!"))),
        ("apv", Some(json!(1))),
    ] {
        let case = format!("{name} as {value:?}");
        add(
            &case,
            with_header(agreement, |h| match value {
                None => {
                    h.remove(name);
                }
                Some(value) => {
                    h.insert(name.into(), value);
                }
            }),
        );
    }
    let epk = header_of(agreement)["epk"].clone();
    for (case, change) in [
        ("an ephemeral key with d", ("d", json!(encode(&[1; 32])))),
        ("an ephemeral key on P-384", ("crv", json!("P-384"))),
        ("an ephemeral key of RSA", ("kty", json!("RSA"))),
        ("an ephemeral key of OKP", ("kty", json!("OKP"))),
        ("an ephemeral x of 31 bytes", ("x", json!(encode(&[1; 31])))),
        ("an ephemeral y of 33 bytes", ("y", json!(encode(&[1; 33])))),
        ("an ephemeral x that is not text", ("x", json!(1))),
    ] {
        let mut key = epk.clone();
        key[change.0] = change.1;
        add(
            case,
            with_header(agreement, |h| {
                h.insert("epk".into(), key);
            }),
        );
    }
    let mut key = epk.clone();
    key.as_object_mut().expect("an object").remove("y");
    add(
        "an ephemeral key without y",
        with_header(agreement, |h| {
            h.insert("epk".into(), key);
        }),
    );
    add(
        "an ephemeral key on RSA-OAEP-256",
        with_header(rsa, |h| {
            h.insert("epk".into(), epk.clone());
        }),
    );
    add(
        "apu on RSA-OAEP-256",
        with_header(rsa, |h| {
            h.insert("apu".into(), json!("QWxpY2U"));
        }),
    );

    // Parts of the wrong length, the header intact.
    add(
        "an encrypted key for ECDH-ES",
        with_part(agreement, 1, &encode(&[1; 40])),
    );
    add(
        "a wrapped key too short",
        with_part(wrapped, 1, &encode(&[1; 39])),
    );
    add(
        "a wrapped key too long",
        with_part(wrapped, 1, &encode(&[1; 41])),
    );
    add("no wrapped key", with_part(wrapped, 1, ""));
    add(
        "an RSA-encrypted key too short",
        with_part(rsa, 1, &encode(&[1; 128])),
    );
    add(
        "an RSA-encrypted key too long",
        with_part(rsa, 1, &encode(&[1; 1025])),
    );
    add(
        "an initialization vector too short",
        with_part(agreement, 2, &encode(&[1; 15])),
    );
    add(
        "an initialization vector of GCM on CBC",
        with_part(agreement, 2, &encode(&[1; 12])),
    );
    add(
        "an initialization vector of CBC on GCM",
        with_part(rsa, 2, &encode(&[1; 16])),
    );
    add("no initialization vector", with_part(agreement, 2, ""));
    add(
        "a tag too short",
        with_part(agreement, 4, &encode(&[1; 15])),
    );
    add("a tag too long", with_part(agreement, 4, &encode(&[1; 17])));
    add("no tag", with_part(rsa, 4, ""));
    add(
        "a CBC ciphertext not of whole blocks",
        with_part(agreement, 3, &encode(&[1; 33])),
    );
    add("no CBC ciphertext", with_part(agreement, 3, ""));
    add(
        "a ciphertext that is not base64url",
        with_part(agreement, 3, "a+b/"),
    );
    add(
        "an object too long",
        with_part(rsa, 3, &"A".repeat(MAX_OBJECT_BYTES)),
    );
    corpus
}

/// Three objects of Hodor's: RSA-OAEP-256 with A256GCM, ECDH-ES with
/// A128CBC-HS256 and ECDH-ES+A128KW with A256CBC-HS512, and the keys that
/// open them.
fn three_objects() -> ((String, Private), (String, Private), (String, Private)) {
    let (rsa_private, rsa_public) = rsa_key();
    let (p256_pkcs8, p256_public) = p256_key();
    let rsa = LAYER
        .encrypt(
            b"{\"sub\":\"248289761001\"}",
            &recipient(&rsa_public),
            KeyManagement::RsaOaep256,
            ContentEncryption::A256Gcm,
            Some("JWT"),
        )
        .expect("encrypted");
    let agreement = LAYER
        .encrypt(
            b"{\"sub\":\"248289761001\"}",
            &recipient(&p256_public),
            KeyManagement::EcdhEs,
            ContentEncryption::A128CbcHs256,
            None,
        )
        .expect("encrypted");
    let wrapped = LAYER
        .encrypt(
            b"{\"sub\":\"248289761001\"}",
            &recipient(&p256_public),
            KeyManagement::EcdhEsA128Kw,
            ContentEncryption::A256CbcHs512,
            None,
        )
        .expect("encrypted");
    (
        (rsa, Private::Rsa(rsa_private)),
        (agreement, Private::P256(p256_private(&p256_pkcs8))),
        (wrapped, Private::P256(p256_private(&p256_pkcs8))),
    )
}

/// A point with coordinates of 32 bytes that is not on P-256.
fn off_the_curve(compact: &str) -> String {
    with_header(compact, |h| {
        let epk = h.get_mut("epk").expect("an ephemeral key");
        epk["y"] = json!(encode(&[7; 32]));
    })
}

#[test]
fn every_malformed_object_of_the_corpus_is_refused_with_the_same_error() {
    let ((rsa, rsa_key), (agreement, agreement_key), (wrapped, wrapped_key)) = three_objects();
    for (key, compact) in [
        (&rsa_key, &rsa),
        (&agreement_key, &agreement),
        (&wrapped_key, &wrapped),
    ] {
        assert_eq!(
            key.open(compact).expect("opens"),
            b"{\"sub\":\"248289761001\"}"
        );
    }

    let corpus = malformed_headers(&rsa, &agreement, &wrapped);
    assert!(corpus.len() > 80, "the corpus has {} objects", corpus.len());
    for (case, compact) in &corpus {
        assert_undecryptable(LAYER.read(compact), case);
    }

    // Objects whose header reads, refused only once a key is used.
    let other_rsa = Private::Rsa(self::rsa_key().0);
    let other_p256 = Private::P256(p256_private(&self::p256_key().0));
    let after_the_header: Vec<(&str, &Private, String)> = vec![
        ("a tag changed", &rsa_key, flipped(&rsa, 4, 0)),
        ("a ciphertext changed", &rsa_key, flipped(&rsa, 3, 0)),
        (
            "an initialization vector changed",
            &rsa_key,
            flipped(&rsa, 2, 0),
        ),
        ("an encrypted key changed", &rsa_key, flipped(&rsa, 1, 0)),
        (
            "a header changed",
            &rsa_key,
            with_header(&rsa, |h| {
                h.insert("kid".into(), json!("key-2"));
            }),
        ),
        (
            "a header without cty",
            &rsa_key,
            with_header(&rsa, |h| {
                h.remove("cty");
            }),
        ),
        ("encrypted to another key", &other_rsa, rsa.clone()),
        (
            "a CBC tag changed",
            &agreement_key,
            flipped(&agreement, 4, 15),
        ),
        (
            "a CBC ciphertext changed",
            &agreement_key,
            flipped(&agreement, 3, 0),
        ),
        (
            "a CBC initialization vector changed",
            &agreement_key,
            flipped(&agreement, 2, 0),
        ),
        (
            "an ephemeral key off the curve",
            &agreement_key,
            off_the_curve(&agreement),
        ),
        (
            "apu added",
            &agreement_key,
            with_header(&agreement, |h| {
                h.insert("apu".into(), json!("QWxpY2U"));
            }),
        ),
        ("agreed with another key", &other_p256, agreement.clone()),
        (
            "a wrapped key changed",
            &wrapped_key,
            flipped(&wrapped, 1, 0),
        ),
        (
            "a wrapped tag changed",
            &wrapped_key,
            flipped(&wrapped, 4, 31),
        ),
        (
            "a wrapped ephemeral key off the curve",
            &wrapped_key,
            off_the_curve(&wrapped),
        ),
        (
            "an RSA object to an elliptic curve key",
            &agreement_key,
            rsa.clone(),
        ),
        ("an agreement to an RSA key", &rsa_key, agreement.clone()),
    ];
    for (case, key, compact) in &after_the_header {
        assert!(LAYER.read(compact).is_ok(), "{case}: the header reads");
        assert_undecryptable(key.open(compact), case);
    }

    // What the provider could not recover, or recovered wrong.
    let object = LAYER.read(&rsa).expect("reads");
    assert_undecryptable(LAYER.open(&object, None), "nothing recovered");
    for length in [0, 31, 33, 64] {
        let recovered = Secret::new(vec![1; length]);
        assert_undecryptable(
            LAYER.open(&object, Some(&recovered)),
            "a key of the wrong length",
        );
    }
    let object = LAYER.read(&agreement).expect("reads");
    assert_undecryptable(LAYER.open(&object, None), "no shared secret");
    assert_undecryptable(
        LAYER.open(&object, Some(&Secret::new(vec![1; 32]))),
        "a wrong shared secret",
    );
}

// The time of the failures.

fn median(samples: &mut [Duration]) -> Duration {
    samples.sort_unstable();
    samples[samples.len() / 2]
}

/// The median time of each case's failure, the cases run in turn so that
/// what slows the machine slows them all.
fn failure_times(cases: &[(&str, &Private, String)]) -> Vec<(String, Duration)> {
    const ROUNDS: usize = 151;
    let mut samples: Vec<Vec<Duration>> = vec![Vec::with_capacity(ROUNDS); cases.len()];
    for _ in 0..ROUNDS {
        for (index, (case, key, compact)) in cases.iter().enumerate() {
            let started = Instant::now();
            let result = key.open(compact);
            samples[index].push(started.elapsed());
            assert!(result.is_err(), "{case}");
        }
    }
    cases
        .iter()
        .zip(samples.iter_mut())
        .map(|((case, _, _), samples)| ((*case).to_owned(), median(samples)))
        .collect()
}

fn assert_alike(times: &[(String, Duration)]) {
    let fastest = times.iter().map(|(_, time)| *time).min().expect("cases");
    let slowest = times.iter().map(|(_, time)| *time).max().expect("cases");
    // The steps are the same; what remains is the noise of the machine.
    assert!(
        slowest.as_secs_f64() <= fastest.as_secs_f64() * 1.5,
        "the failures take different times: {times:?}"
    );
}

#[test]
fn every_failure_after_the_header_takes_the_same_time() {
    let ((rsa, rsa_key), (agreement, agreement_key), (wrapped, wrapped_key)) = three_objects();
    // Each object's failures among themselves: an algorithm is read from
    // the header, so the time of one against another tells nothing.
    assert_alike(&failure_times(&[
        ("a tag changed", &rsa_key, flipped(&rsa, 4, 0)),
        ("a ciphertext changed", &rsa_key, flipped(&rsa, 3, 0)),
        ("an encrypted key changed", &rsa_key, flipped(&rsa, 1, 0)),
        (
            "a content key of the wrong length",
            &rsa_key,
            with_part(&rsa, 1, &encode(&rsa_key.encrypt_content_key(&[1; 16]))),
        ),
    ]));
    assert_alike(&failure_times(&[
        ("a tag changed", &agreement_key, flipped(&agreement, 4, 0)),
        (
            "a ciphertext changed",
            &agreement_key,
            flipped(&agreement, 3, 0),
        ),
        (
            "a last block changed",
            &agreement_key,
            flipped(&agreement, 3, 16),
        ),
        (
            "an ephemeral key off the curve",
            &agreement_key,
            off_the_curve(&agreement),
        ),
    ]));
    assert_alike(&failure_times(&[
        ("a tag changed", &wrapped_key, flipped(&wrapped, 4, 0)),
        (
            "a wrapped key changed",
            &wrapped_key,
            flipped(&wrapped, 1, 0),
        ),
        (
            "an ephemeral key off the curve",
            &wrapped_key,
            off_the_curve(&wrapped),
        ),
    ]));
}

// The independent library.

fn josekit_public(key: &PublicKey) -> Jwk {
    let map = match key {
        PublicKey::Rsa { modulus, exponent } => {
            json!({"kty": "RSA", "use": "enc", "n": encode(modulus), "e": encode(exponent)})
        }
        PublicKey::P256 { x, y } => {
            json!({"kty": "EC", "use": "enc", "crv": "P-256", "x": encode(x), "y": encode(y)})
        }
        PublicKey::Ed25519 { .. } => panic!("not a key for encryption"),
    };
    let Value::Object(map) = map else {
        panic!("an object")
    };
    Jwk::from_map(map).expect("a key")
}

fn josekit_decrypt(algorithm: KeyManagement, pkcs8: &[u8], compact: &str) -> (Vec<u8>, JweHeader) {
    match algorithm {
        KeyManagement::RsaOaep => jwe::deserialize_compact(
            compact,
            &jwe::RSA_OAEP.decrypter_from_der(pkcs8).expect("key"),
        ),
        KeyManagement::RsaOaep256 => jwe::deserialize_compact(
            compact,
            &jwe::RSA_OAEP_256.decrypter_from_der(pkcs8).expect("key"),
        ),
        KeyManagement::EcdhEs => jwe::deserialize_compact(
            compact,
            &jwe::ECDH_ES.decrypter_from_der(pkcs8).expect("key"),
        ),
        KeyManagement::EcdhEsA128Kw => jwe::deserialize_compact(
            compact,
            &jwe::ECDH_ES_A128KW.decrypter_from_der(pkcs8).expect("key"),
        ),
        KeyManagement::EcdhEsA256Kw => jwe::deserialize_compact(
            compact,
            &jwe::ECDH_ES_A256KW.decrypter_from_der(pkcs8).expect("key"),
        ),
    }
    .expect("josekit opens it")
}

fn josekit_encrypt(
    algorithm: KeyManagement,
    content: ContentEncryption,
    public: &PublicKey,
    plaintext: &[u8],
) -> String {
    let mut header = JweHeader::new();
    header.set_content_encryption(content.as_str());
    header.set_key_id("key-1");
    let jwk = josekit_public(public);
    match algorithm {
        KeyManagement::RsaOaep => jwe::serialize_compact(
            plaintext,
            &header,
            &jwe::RSA_OAEP.encrypter_from_jwk(&jwk).expect("key"),
        ),
        KeyManagement::RsaOaep256 => jwe::serialize_compact(
            plaintext,
            &header,
            &jwe::RSA_OAEP_256.encrypter_from_jwk(&jwk).expect("key"),
        ),
        KeyManagement::EcdhEs => jwe::serialize_compact(
            plaintext,
            &header,
            &jwe::ECDH_ES.encrypter_from_jwk(&jwk).expect("key"),
        ),
        KeyManagement::EcdhEsA128Kw => jwe::serialize_compact(
            plaintext,
            &header,
            &jwe::ECDH_ES_A128KW.encrypter_from_jwk(&jwk).expect("key"),
        ),
        KeyManagement::EcdhEsA256Kw => jwe::serialize_compact(
            plaintext,
            &header,
            &jwe::ECDH_ES_A256KW.encrypter_from_jwk(&jwk).expect("key"),
        ),
    }
    .expect("josekit encrypts")
}

#[test]
fn what_hodor_encrypts_opens_with_josekit_and_what_josekit_encrypts_opens_with_hodor() {
    let (rsa_pkcs8, rsa_public) = rsa_key();
    let (p256_pkcs8, p256_public) = p256_key();
    let plaintext = PLAINTEXT.as_bytes();
    for algorithm in KeyManagement::ALL {
        let (pkcs8, public, private) = if algorithm.is_agreement() {
            (
                &p256_pkcs8,
                &p256_public,
                Private::P256(p256_private(&p256_pkcs8)),
            )
        } else {
            (&rsa_pkcs8, &rsa_public, Private::Rsa(rsa_pkcs8.clone()))
        };
        for content in ContentEncryption::ALL {
            let pair = format!("{} with {}", algorithm.as_str(), content.as_str());
            let compact = LAYER
                .encrypt(
                    plaintext,
                    &recipient(public),
                    algorithm,
                    content,
                    Some("JWT"),
                )
                .expect("encrypted");
            let (opened, header) = josekit_decrypt(algorithm, pkcs8, &compact);
            assert_eq!(opened, plaintext, "{pair}: josekit opens Hodor's");
            assert_eq!(header.algorithm(), Some(algorithm.as_str()), "{pair}");
            assert_eq!(
                header.content_encryption(),
                Some(content.as_str()),
                "{pair}"
            );
            assert_eq!(header.key_id(), Some("key-1"), "{pair}");
            assert_eq!(header.content_type(), Some("JWT"), "{pair}");

            let compact = josekit_encrypt(algorithm, content, public, plaintext);
            assert_eq!(
                private.open(&compact).expect(&pair),
                plaintext,
                "{pair}: Hodor opens josekit's"
            );
        }
    }
}

#[test]
fn hodor_writes_only_the_members_it_names() {
    let (_, rsa_public) = rsa_key();
    let (_, p256_public) = p256_key();
    let compact = LAYER
        .encrypt(
            b"x",
            &recipient(&rsa_public),
            KeyManagement::RsaOaep256,
            ContentEncryption::A128Gcm,
            None,
        )
        .expect("encrypted");
    let header =
        String::from_utf8(decode(compact.split('.').next().expect("header"))).expect("text");
    assert_eq!(
        header,
        r#"{"alg":"RSA-OAEP-256","enc":"A128GCM","kid":"key-1"}"#
    );
    let compact = LAYER
        .encrypt(
            b"x",
            &RecipientKey {
                key_id: None,
                key: p256_public,
            },
            KeyManagement::EcdhEs,
            ContentEncryption::A256Gcm,
            Some("JWT"),
        )
        .expect("encrypted");
    let header = header_of(&compact);
    let members: Vec<&str> = header.keys().map(String::as_str).collect();
    assert_eq!(members.len(), 4, "{members:?}");
    for member in ["alg", "enc", "cty", "epk"] {
        assert!(header.contains_key(member), "{member}");
    }
    assert_eq!(
        compact.split('.').nth(1),
        Some(""),
        "no encrypted key for ECDH-ES"
    );
}

#[test]
fn a_key_that_cannot_receive_is_refused() {
    let (_, rsa_public) = rsa_key();
    let (_, p256_public) = p256_key();
    let short = PublicKey::Rsa {
        modulus: vec![0xff; 128],
        exponent: vec![1, 0, 1],
    };
    let off_the_curve = PublicKey::P256 {
        x: vec![7; 32],
        y: vec![7; 32],
    };
    for (case, key, algorithm) in [
        ("an RSA key for ECDH-ES", &rsa_public, KeyManagement::EcdhEs),
        ("a point for RSA-OAEP", &p256_public, KeyManagement::RsaOaep),
        ("an RSA key of 1024 bits", &short, KeyManagement::RsaOaep256),
        (
            "a point off the curve",
            &off_the_curve,
            KeyManagement::EcdhEsA128Kw,
        ),
        (
            "an Ed25519 key",
            &PublicKey::Ed25519 { x: vec![1; 32] },
            KeyManagement::EcdhEs,
        ),
    ] {
        let error = LAYER
            .encrypt(
                b"x",
                &recipient(key),
                algorithm,
                ContentEncryption::A128Gcm,
                None,
            )
            .expect_err(case);
        assert_eq!(error.code(), "encryption.recipient_unusable", "{case}");
    }
}

#[test]
fn every_object_has_its_own_content_key_and_initialization_vector() {
    let (_, public) = p256_key();
    let first = LAYER
        .encrypt(
            b"x",
            &recipient(&public),
            KeyManagement::EcdhEs,
            ContentEncryption::A128Gcm,
            None,
        )
        .expect("encrypted");
    let second = LAYER
        .encrypt(
            b"x",
            &recipient(&public),
            KeyManagement::EcdhEs,
            ContentEncryption::A128Gcm,
            None,
        )
        .expect("encrypted");
    assert_ne!(
        first.split('.').next(),
        second.split('.').next(),
        "a new ephemeral key"
    );
    assert_ne!(
        first.split('.').nth(2),
        second.split('.').nth(2),
        "a new initialization vector"
    );
}
