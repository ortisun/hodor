//! The rules of the guards of the administration interface: idempotency
//! keys, the fingerprint of a request, the tag of a read, and how long
//! each is kept.
//!
//! See `docs/architecture/contexts/tenant.md`, "Guards of the
//! administration interface", and Decision 0109.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::{Digest, DomainError};
use time::Duration;

/// How long an idempotency key is kept from its first request.
pub const IDEMPOTENCY_KEY_LIFETIME: Duration = Duration::hours(24);

/// How long the first request with a key holds it while it is answered.
/// A claim past this, whose request never finished, may be taken again.
pub const IDEMPOTENCY_CLAIM_LIFETIME: Duration = Duration::seconds(60);

/// How long a lock of a resource is held at most.
pub const RESOURCE_LOCK_LIFETIME: Duration = Duration::seconds(30);

/// The purpose a kept answer is sealed for.
pub const IDEMPOTENCY_ANSWER_PURPOSE: &str = "tenant.idempotency_answer";

/// The longest idempotency key, in characters.
pub const LONGEST_IDEMPOTENCY_KEY: usize = 255;

/// The value of an `Idempotency-Key` header: 1 to 255 visible ASCII
/// characters, from `!` to `~`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// Reads a key as a caller sent it.
    ///
    /// # Errors
    ///
    /// Returns `request.idempotency_key_invalid` when it is empty, longer
    /// than 255 characters, or holds anything but visible ASCII.
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        let visible = value.bytes().all(|byte| (b'!'..=b'~').contains(&byte));
        if value.is_empty() || value.len() > LONGEST_IDEMPOTENCY_KEY || !visible {
            return Err(DomainError::invalid(
                "request.idempotency_key_invalid",
                "Idempotency-Key must be 1 to 255 visible ASCII characters",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// The key as it was sent.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for IdempotencyKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("IdempotencyKey").field(&self.0).finish()
    }
}

/// What a request with a key asked: the SHA-256 of its method, a line
/// feed, its path, a line feed and its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// The fingerprint of a request.
    #[must_use]
    pub fn of(digest: &dyn Digest, method: &str, path: &str, body: &[u8]) -> Self {
        let mut data = Vec::with_capacity(method.len() + path.len() + body.len() + 2);
        data.extend_from_slice(method.as_bytes());
        data.push(b'\n');
        data.extend_from_slice(path.as_bytes());
        data.push(b'\n');
        data.extend_from_slice(body);
        Self(digest.sha256(&data))
    }

    /// A fingerprint as it was stored.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Its 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The tag of a version of a resource: the SHA-256 of what its read
/// answers, in base64url without padding, between quotation marks, as an
/// entity tag of HTTP.
#[must_use]
pub fn tag_of(digest: &dyn Digest, body: &[u8]) -> String {
    format!("\"{}\"", URL_SAFE_NO_PAD.encode(digest.sha256(body)))
}

/// Whether a header of `If-Match` or `If-None-Match` names `tag`: `*`, or
/// a list of entity tags separated by commas, one of which is `tag`.
/// A weak tag, `W/"…"`, names the same version as its strong form: a tag
/// of Hodor is never weak, and a client that wrote one meant this one.
#[must_use]
pub fn names(header: &str, tag: &str) -> bool {
    header
        .split(',')
        .map(str::trim)
        .any(|named| named == "*" || named.strip_prefix("W/").unwrap_or(named) == tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hodor_kernel::random::testing::FakeDigest;

    #[test]
    fn a_key_is_one_to_255_visible_ascii_characters() {
        for good in [
            "a",
            "6f1c2d4e-9a87-4b1e-8f2a-3c9d0e5b7a10",
            "!~",
            &"k".repeat(255),
        ] {
            assert_eq!(IdempotencyKey::parse(good).expect(good).as_str(), good);
        }
        for bad in ["", " ", "a b", "é", "tab\there", &"k".repeat(256), "line\n"] {
            let error = IdempotencyKey::parse(bad).expect_err(bad);
            assert_eq!(error.code(), "request.idempotency_key_invalid", "{bad:?}");
        }
    }

    #[test]
    fn a_fingerprint_tells_the_method_the_path_and_the_body_apart() {
        let digest = FakeDigest;
        let one = Fingerprint::of(&digest, "POST", "/users", b"{\"email\":\"a@example.com\"}");
        assert_eq!(
            one,
            Fingerprint::of(&digest, "POST", "/users", b"{\"email\":\"a@example.com\"}")
        );
        for other in [
            Fingerprint::of(&digest, "PUT", "/users", b"{\"email\":\"a@example.com\"}"),
            Fingerprint::of(&digest, "POST", "/groups", b"{\"email\":\"a@example.com\"}"),
            Fingerprint::of(&digest, "POST", "/users", b"{\"email\":\"b@example.com\"}"),
            // The separators keep a path and a body from running together.
            Fingerprint::of(
                &digest,
                "POST",
                "/users\n{",
                b"\"email\":\"a@example.com\"}",
            ),
        ] {
            assert_ne!(one, other);
        }
        assert_eq!(Fingerprint::from_bytes(*one.as_bytes()), one);
    }

    #[test]
    fn a_tag_is_the_quoted_digest_of_the_body() {
        let digest = FakeDigest;
        let tag = tag_of(&digest, b"{\"name\":\"Shop\"}");
        assert!(tag.starts_with('"') && tag.ends_with('"'), "{tag}");
        assert_eq!(tag.len(), 45, "{tag}");
        assert_eq!(tag, tag_of(&digest, b"{\"name\":\"Shop\"}"));
        assert_ne!(tag, tag_of(&digest, b"{\"name\":\"Shop!\"}"));
    }

    #[test]
    fn a_precondition_names_a_tag_in_a_list_or_any_with_a_star() {
        let tag = "\"abc\"";
        assert!(names("\"abc\"", tag));
        assert!(names("\"x\", \"abc\"", tag));
        assert!(names("*", tag));
        assert!(names("W/\"abc\"", tag));
        assert!(!names("\"abd\"", tag));
        assert!(!names("abc", tag));
        assert!(!names("", tag));
    }
}
