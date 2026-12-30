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
pub(crate) const GCM: &str = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
pub(crate) const OAEP: &str = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
const MGF: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha256";
const ELEMENT: &str = "http://www.w3.org/2001/04/xmlenc#Element";

/// An explicitly configured recipient, independent of request signing keys.
pub struct EncryptionKey(pub(crate) OaepPublicEncryptingKey);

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

use crate::{
    Reason, Refusal,
    names::{ASSERTION, PROTOCOL},
    response::is,
};
use std::ops::Range;
use xml_sec::{DocumentView, Node};

/// Bounded, inline XML Encryption data. The client never chooses an algorithm,
/// a tenant or a private key. The data includes the GCM nonce and tag.
pub struct EncryptedElement {
    pub wrapped_key: Vec<u8>,
    pub data: Vec<u8>,
}

impl std::fmt::Debug for EncryptedElement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedElement").finish_non_exhaustive()
    }
}

pub(crate) struct Part {
    pub range: Range<usize>,
    pub name: &'static str,
    pub encrypted: EncryptedElement,
}

// Only the fixed element hierarchy is accepted. No retrieval methods,
// references, transforms, alternate key sources or user-selected OAEP labels.
fn parts<'a, const N: usize>(n: Node<'a, 'a>) -> Option<[Node<'a, 'a>; N]> {
    if n.children().any(|c| {
        !c.is_element() && !(c.is_text() && c.text().unwrap_or_default().trim().is_empty())
    }) {
        return None;
    }
    n.children()
        .filter(Node::is_element)
        .collect::<Vec<_>>()
        .try_into()
        .ok()
}

fn method(n: Node<'_, '_>, ns: &str, name: &str, algorithm: &str) -> bool {
    is(n, ns, name) && n.attributes().len() == 1 && n.attribute("Algorithm") == Some(algorithm)
}

fn cipher(n: Node<'_, '_>) -> Option<Vec<u8>> {
    let [value] = parts(n)?;
    if !is(n, ENC, "CipherData")
        || !is(value, ENC, "CipherValue")
        || n.attributes().len() != 0
        || value.attributes().len() != 0
        || value.children().count() != 1
        || !value.first_child()?.is_text()
    {
        return None;
    }
    STANDARD
        .decode(value.text()?.split_ascii_whitespace().collect::<String>())
        .ok()
}

fn inline(wrapper: Node<'_, '_>) -> Option<EncryptedElement> {
    let [data] = parts(wrapper)?;
    let [algorithm, info, content] = parts(data)?;
    let [key] = parts(info)?;
    let [transport, wrapped] = parts(key)?;
    let [digest, mgf] = parts(transport)?;
    if wrapper.attributes().len() != 0
        || !is(data, ENC, "EncryptedData")
        || data.attribute("Type") != Some(ELEMENT)
        || data
            .attributes()
            .any(|a| a.namespace().is_some() || !matches!(a.name(), "Id" | "Type"))
        || !method(algorithm, ENC, "EncryptionMethod", GCM)
        || parts::<0>(algorithm).is_none()
        || !is(info, SIGNATURE, "KeyInfo")
        || info.attributes().len() != 0
        || !is(key, ENC, "EncryptedKey")
        || key
            .attributes()
            .any(|a| a.namespace().is_some() || a.name() != "Id")
        || !method(transport, ENC, "EncryptionMethod", OAEP)
        || !method(digest, SIGNATURE, "DigestMethod", SHA256)
        || parts::<0>(digest).is_none()
        || !method(mgf, ENC11, "MGF", MGF)
        || parts::<0>(mgf).is_none()
    {
        return None;
    }
    let wrapped_key = cipher(wrapped)?;
    let data = cipher(content)?;
    if !(256..=1024).contains(&wrapped_key.len()) || data.len() <= 12 + 16 {
        return None;
    }
    Some(EncryptedElement { wrapped_key, data })
}

pub(crate) fn inspect(view: DocumentView<'_>) -> Result<Vec<Part>, Refusal> {
    let tree = view.document();
    let root = tree.root_element();
    let mut result = Vec::new();
    let mut count = 0;
    for n in tree.descendants().filter(Node::is_element) {
        if is(n, ENC, "EncryptedData") {
            count += 1;
        }
        let Some(kind) = n
            .tag_name()
            .namespace()
            .filter(|ns| *ns == ASSERTION)
            .map(|_| n.tag_name().name())
        else {
            continue;
        };
        let (name, parent, depth) = match kind {
            "EncryptedAssertion" => ("Assertion", "Response", 1),
            "EncryptedID" => ("NameID", "Subject", 3),
            "EncryptedAttribute" => ("Attribute", "AttributeStatement", 3),
            _ => continue,
        };
        let p = n.parent_element().ok_or(Reason::Encrypted)?;
        if result.len() >= 16
            || !is(root, PROTOCOL, "Response")
            || !is(p, if depth == 1 { PROTOCOL } else { ASSERTION }, parent)
            || (depth == 1 && p.id() != root.id())
            || (depth == 3
                && p.parent_element().is_none_or(|a| {
                    !is(a, ASSERTION, "Assertion")
                        || a.parent_element().is_none_or(|r| r.id() != root.id())
                }))
        {
            return Err(Reason::Encrypted.into());
        }
        result.push(Part {
            range: n.range(),
            name,
            encrypted: inline(n).ok_or(Reason::Encrypted)?,
        });
    }
    if count != result.len()
        || (!result.is_empty()
            && (tree.descendants().any(|n| n.is_pi() || n.is_comment())
                || tree
                    .descendants()
                    .filter(|n| {
                        is(*n, ASSERTION, "Assertion") || is(*n, ASSERTION, "EncryptedAssertion")
                    })
                    .count()
                    != 1))
    {
        return Err(Reason::Encrypted.into());
    }
    Ok(result)
}
