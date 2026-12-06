//! A code by text message: to sign in, as a second factor, or to verify a
//! phone number. Kept as the SHA-256 of its six digits, for the sign-in
//! that asked or the person verifying a number.
//!
//! Specified in `docs/architecture/contexts/authentication.md`, "Codes by
//! text message" and "Adding a phone number", and Decision 0134.

use crate::domain::email::EmailSecret;
use crate::domain::transaction::{AuthTransaction, TransactionId};
use hodor_kernel::{Digest, DomainError, RandomSource, Timestamp, UserId};
use std::fmt;
use time::Duration;

hodor_kernel::define_id!(
    /// Identifies a code by text message.
    TextMessageCodeId
);

/// What a code by text message is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TextMessagePurpose {
    /// The alternative `text_message_code`, in place of the identifier and
    /// the password.
    SignIn,
    /// The step `text_message`, after the first factor.
    SecondFactor,
    /// Adding a phone number to an account.
    PhoneVerification,
}

impl TextMessagePurpose {
    /// The name it is stored and recorded under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignIn => "sign_in",
            Self::SecondFactor => "second_factor",
            Self::PhoneVerification => "phone_verification",
        }
    }

    /// Reads a stored purpose.
    ///
    /// # Errors
    ///
    /// Returns an internal error for a name that is not a purpose.
    pub fn from_stored(value: &str) -> Result<Self, DomainError> {
        [Self::SignIn, Self::SecondFactor, Self::PhoneVerification]
            .into_iter()
            .find(|purpose| purpose.as_str() == value)
            .ok_or_else(|| {
                DomainError::internal(
                    "authentication.stored_data_invalid",
                    "the code by text message could not be loaded",
                )
                .with_detail(format!("unknown stored purpose `{value}`"))
            })
    }
}

/// The SHA-256 of a code: all that is stored.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TextMessageCodeHash([u8; 32]);

impl TextMessageCodeHash {
    /// The hash of what a person presented, or `None` when it is not six
    /// digits. Spaces around it are not part of it.
    #[must_use]
    pub fn of_presented(value: &str, digest: &dyn Digest) -> Option<Self> {
        let value = value.trim();
        let well_formed =
            value.len() == EmailSecret::CODE_DIGITS && value.bytes().all(|b| b.is_ascii_digit());
        well_formed.then(|| Self(digest.sha256(value.as_bytes())))
    }

    /// A hash read back from storage.
    #[must_use]
    pub const fn from_stored(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The bytes, for storage.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Whether two hashes are the same, looking at every byte.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        self.0
            .iter()
            .zip(other.0.iter())
            .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
            == 0
    }
}

impl fmt::Debug for TextMessageCodeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TextMessageCodeHash(..)")
    }
}

/// A code by text message, as it is stored.
#[derive(Clone, PartialEq, Eq)]
pub struct TextMessageCodeSnapshot {
    /// The code.
    pub id: TextMessageCodeId,
    /// What it is for.
    pub purpose: TextMessagePurpose,
    /// The sign-in that asked, for `sign_in` and `second_factor`.
    pub transaction_id: Option<TransactionId>,
    /// A digest of the number asked about, made as the identifier step
    /// makes it: what attempts are counted by.
    pub number_key: [u8; 32],
    /// The number being verified, for `phone_verification` only.
    pub phone_number: Option<String>,
    /// The person it signs in or verifies a number for, or nobody when
    /// the number belongs to no one who may sign in.
    pub user_id: Option<UserId>,
    /// The SHA-256 of the code.
    pub code_hash: TextMessageCodeHash,
    /// Wrong codes of a verification.
    pub rejections: u8,
    /// When it was made.
    pub created_at: Timestamp,
    /// When it stops being good.
    pub expires_at: Timestamp,
    /// When it was used, if it was.
    pub used_at: Option<Timestamp>,
}

impl fmt::Debug for TextMessageCodeSnapshot {
    /// The number is left out: it is personal.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TextMessageCodeSnapshot")
            .field("id", &self.id)
            .field("purpose", &self.purpose)
            .field("transaction_id", &self.transaction_id)
            .field("user_id", &self.user_id)
            .field("rejections", &self.rejections)
            .field("expires_at", &self.expires_at)
            .field("used_at", &self.used_at)
            .finish_non_exhaustive()
    }
}

/// A code sent by text message. Good once, for five minutes and never past
/// its sign-in, and only when it belongs to someone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextMessageCode {
    state: TextMessageCodeSnapshot,
}

impl TextMessageCode {
    /// How long a code lives, at most.
    pub const LIFETIME: Duration = Duration::minutes(5);
    /// Wrong codes that end a verification.
    pub const MAX_REJECTIONS: u8 = 5;

    /// Makes a code for `transaction`, for the alternative or the step,
    /// which the person asked for at `now`. Returns it and the code to
    /// send; for nobody the code is made all the same and never sent.
    #[must_use]
    pub fn issue_for_sign_in(
        transaction: &AuthTransaction,
        purpose: TextMessagePurpose,
        number_key: [u8; 32],
        user_id: Option<UserId>,
        now: Timestamp,
        random: &dyn RandomSource,
        digest: &dyn Digest,
    ) -> (Self, String) {
        let expires_at = (now + Self::LIFETIME).min(transaction.snapshot().expires_at);
        Self::issue(
            purpose,
            Some(transaction.id()),
            number_key,
            None,
            user_id,
            (now, expires_at),
            random,
            digest,
        )
    }

    /// Makes a code that adds `phone_number`, written in E.164, to the
    /// person's account.
    #[must_use]
    pub fn issue_for_verification(
        user_id: UserId,
        phone_number: &str,
        number_key: [u8; 32],
        now: Timestamp,
        random: &dyn RandomSource,
        digest: &dyn Digest,
    ) -> (Self, String) {
        Self::issue(
            TextMessagePurpose::PhoneVerification,
            None,
            number_key,
            Some(phone_number.to_owned()),
            Some(user_id),
            (now, now + Self::LIFETIME),
            random,
            digest,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn issue(
        purpose: TextMessagePurpose,
        transaction_id: Option<TransactionId>,
        number_key: [u8; 32],
        phone_number: Option<String>,
        user_id: Option<UserId>,
        (now, expires_at): (Timestamp, Timestamp),
        random: &dyn RandomSource,
        digest: &dyn Digest,
    ) -> (Self, String) {
        let code = six_digits(random);
        let made = Self {
            state: TextMessageCodeSnapshot {
                id: TextMessageCodeId::generate(),
                purpose,
                transaction_id,
                number_key,
                phone_number,
                user_id,
                code_hash: TextMessageCodeHash(digest.sha256(code.as_bytes())),
                rejections: 0,
                created_at: now,
                expires_at,
                used_at: None,
            },
        };
        (made, code)
    }

    /// Rebuilds a code from storage.
    #[must_use]
    pub const fn from_snapshot(state: TextMessageCodeSnapshot) -> Self {
        Self { state }
    }

    /// The stored state.
    #[must_use]
    pub const fn snapshot(&self) -> &TextMessageCodeSnapshot {
        &self.state
    }

    /// Whether the code may still be presented at `now`: unused, unexpired
    /// and, for a verification, not ended by wrong codes.
    #[must_use]
    pub fn waits_at(&self, now: Timestamp) -> bool {
        self.state.used_at.is_none()
            && now < self.state.expires_at
            && self.state.rejections < Self::MAX_REJECTIONS
    }

    /// Whether `presented`, for `purpose`, is accepted at `now`: waiting,
    /// of this purpose, belonging to someone, with this hash.
    #[must_use]
    pub fn accepts(
        &self,
        purpose: TextMessagePurpose,
        presented: &TextMessageCodeHash,
        now: Timestamp,
    ) -> bool {
        self.state.purpose == purpose
            && self.waits_at(now)
            && self.state.user_id.is_some()
            && self.state.code_hash.matches(presented)
    }

    /// Records that it was used at `now`.
    pub fn mark_used(&mut self, now: Timestamp) {
        self.state.used_at = Some(now);
    }

    /// Records a wrong code of a verification.
    pub fn record_rejection(&mut self) {
        self.state.rejections = self.state.rejections.saturating_add(1);
    }
}

/// Six random digits. Eight random bytes reduced to a million values: the
/// bias is below one in ten thousand billion.
fn six_digits(random: &dyn RandomSource) -> String {
    let mut bytes = [0_u8; 8];
    random.fill(&mut bytes);
    let value = u64::from_be_bytes(bytes) % 1_000_000;
    format!("{value:06}")
}

/// What using a code up led to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextMessageUse {
    /// It was good and is now used: it signs in this person.
    Accepted(UserId),
    /// It was the right one, and another request used it a moment ago.
    AlreadyUsed,
    /// Anything else: wrong, expired, replaced, of the other purpose,
    /// belonging to nobody, or nothing was asked for.
    Refused,
}

/// The end of a phone number, for a page to show: two dots and its last
/// two digits.
#[must_use]
pub fn number_hint(phone_number: &str) -> String {
    let digits: Vec<char> = phone_number.chars().filter(char::is_ascii_digit).collect();
    let last: String = digits[digits.len().saturating_sub(2)..].iter().collect();
    format!("••{last}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::flow::AuthFlow;
    use hodor_kernel::random::testing::{CountingRandom, FakeDigest};
    use hodor_session::api::ClientInfo;

    const NOW: Timestamp = Timestamp::UNIX_EPOCH;

    fn transaction() -> AuthTransaction {
        AuthTransaction::start(&AuthFlow::built_in(), ClientInfo::default(), [7; 32], NOW)
    }

    #[test]
    fn a_code_is_six_digits_kept_as_its_hash_for_five_minutes() {
        let (code, sent) = TextMessageCode::issue_for_sign_in(
            &transaction(),
            TextMessagePurpose::SignIn,
            [1; 32],
            Some(UserId::generate()),
            NOW,
            &CountingRandom::default(),
            &FakeDigest,
        );
        assert_eq!(sent.len(), 6);
        assert!(sent.bytes().all(|byte| byte.is_ascii_digit()));
        let presented = TextMessageCodeHash::of_presented(&format!(" {sent} "), &FakeDigest)
            .expect("six digits");
        assert!(code.accepts(TextMessagePurpose::SignIn, &presented, NOW));
        assert!(!code.accepts(TextMessagePurpose::SecondFactor, &presented, NOW));
        assert!(!code.accepts(
            TextMessagePurpose::SignIn,
            &presented,
            NOW + TextMessageCode::LIFETIME
        ));
        assert_eq!(code.snapshot().expires_at, NOW + Duration::minutes(5));
        assert!(!format!("{code:?}").contains(&sent));
    }

    #[test]
    fn a_code_for_nobody_is_never_accepted_and_malformed_codes_have_no_hash() {
        let (code, sent) = TextMessageCode::issue_for_sign_in(
            &transaction(),
            TextMessagePurpose::SignIn,
            [1; 32],
            None,
            NOW,
            &CountingRandom::default(),
            &FakeDigest,
        );
        let presented = TextMessageCodeHash::of_presented(&sent, &FakeDigest).expect("hash");
        assert!(!code.accepts(TextMessagePurpose::SignIn, &presented, NOW));
        for malformed in ["", "12345", "1234567", "12345a", "١٢٣٤٥٦"] {
            assert!(TextMessageCodeHash::of_presented(malformed, &FakeDigest).is_none());
        }
    }

    #[test]
    fn five_wrong_codes_end_a_verification() {
        let (mut code, _) = TextMessageCode::issue_for_verification(
            UserId::generate(),
            "+5511912345678",
            [2; 32],
            NOW,
            &CountingRandom::default(),
            &FakeDigest,
        );
        assert_eq!(
            code.snapshot().purpose,
            TextMessagePurpose::PhoneVerification
        );
        for _ in 0..4 {
            code.record_rejection();
            assert!(code.waits_at(NOW));
        }
        code.record_rejection();
        assert!(!code.waits_at(NOW));
        assert!(!format!("{code:?}").contains("5511912345678"));
    }

    #[test]
    fn purposes_read_back_and_a_hint_shows_two_digits() {
        for purpose in [
            TextMessagePurpose::SignIn,
            TextMessagePurpose::SecondFactor,
            TextMessagePurpose::PhoneVerification,
        ] {
            assert_eq!(
                TextMessagePurpose::from_stored(purpose.as_str()).ok(),
                Some(purpose)
            );
        }
        assert!(TextMessagePurpose::from_stored("voice").is_err());
        assert_eq!(number_hint("+5511912345678"), "••78");
    }
}
