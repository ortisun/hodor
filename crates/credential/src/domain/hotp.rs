//! HOTP tokens: counter-based one-time passwords (RFC 4226).
//!
//! The rules of `docs/architecture/contexts/credential.md`, "HOTP tokens",
//! and Decision 0134. The keyed hash itself is computed behind a port;
//! this module turns its result into digits and decides which counters a
//! code may belong to.

use crate::domain::totp::{base32, escape};
use hodor_kernel::{DomainError, DomainEvent, SealedSecret, Secret, Timestamp, UserId};
use serde::Serialize;
use std::fmt;
use time::Duration;

hodor_kernel::define_id!(
    /// Identifies a user's HOTP token, or an enrollment of one waiting to
    /// be confirmed.
    HotpId
);

/// The length of a secret Hodor makes, in bytes: 160 bits, as RFC 4226
/// recommends.
pub(crate) const SECRET_BYTES: usize = 20;
/// The shortest secret of an imported token, in bytes: RFC 4226 asks for
/// at least 128 bits.
pub const SHORTEST_IMPORTED_SECRET: usize = 16;
/// The longest secret of an imported token, in bytes.
pub const LONGEST_IMPORTED_SECRET: usize = 64;
/// How many counters, from the stored one, a single code is looked for
/// over.
pub const LOOK_AHEAD: u64 = 10;
/// How many counters, from the stored one, two codes in a row are looked
/// for over.
pub const RESYNCHRONIZATION_WINDOW: u64 = 1_000;
/// How long an enrollment waits to be confirmed.
pub const ENROLLMENT_LIFETIME: Duration = Duration::minutes(10);
/// The purpose the secret is sealed for.
pub const SEALING_PURPOSE: &str = "credential.hotp_secret";
/// The largest counter stored: what a signed 64-bit column holds, less
/// the windows, so that a counter moved past them still fits.
pub const LARGEST_COUNTER: u64 = (i64::MAX as u64) - 2 * RESYNCHRONIZATION_WINDOW;

/// How many digits a token shows: six, or eight for an imported token
/// that shows eight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotpDigits {
    /// Six digits, as every enrolled token.
    Six,
    /// Eight digits.
    Eight,
}

impl HotpDigits {
    /// Reads a number of digits.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` with `credential.hotp_digits_invalid` for
    /// anything but 6 and 8.
    pub fn from_count(count: u8) -> Result<Self, DomainError> {
        match count {
            6 => Ok(Self::Six),
            8 => Ok(Self::Eight),
            _ => Err(DomainError::invalid(
                "credential.hotp_digits_invalid",
                "an HOTP token shows 6 or 8 digits",
            )),
        }
    }

    /// The number of digits.
    #[must_use]
    pub const fn count(self) -> u8 {
        match self {
            Self::Six => 6,
            Self::Eight => 8,
        }
    }

    const fn modulus(self) -> u32 {
        match self {
            Self::Six => 1_000_000,
            Self::Eight => 100_000_000,
        }
    }
}

/// The code of a counter, from the HMAC-SHA-1 of the counter's big-endian
/// bytes under the secret, by the dynamic truncation of RFC 4226, section
/// 5.3.
#[must_use]
pub(crate) fn code_from_mac(mac: &[u8; 20], digits: HotpDigits) -> u32 {
    let offset = usize::from(mac[19] & 0x0f);
    let binary = (u32::from(mac[offset]) & 0x7f) << 24
        | u32::from(mac[offset + 1]) << 16
        | u32::from(mac[offset + 2]) << 8
        | u32::from(mac[offset + 3]);
    binary % digits.modulus()
}

/// What a person typed, as a code of a token showing `digits`, if it has
/// the shape of one once spaces are taken out.
#[must_use]
pub(crate) fn parse_code(typed: &str, digits: HotpDigits) -> Option<u32> {
    let compact: String = typed.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() != usize::from(digits.count()) || !compact.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    compact.parse().ok()
}

/// The counter of the first code of `codes` that equals `typed`, looking
/// at every one so that the time taken does not depend on where it is.
#[must_use]
pub(crate) fn first_match(codes: &[(u64, u32)], typed: u32) -> Option<u64> {
    let mut found = None;
    for &(counter, code) in codes {
        let same = code == typed;
        if same && found.is_none() {
            found = Some(counter);
        }
    }
    found
}

/// The first counter `i` of `codes`, in order, whose code is `first` and
/// whose next counter's code is `second`.
#[must_use]
pub(crate) fn first_pair(codes: &[(u64, u32)], first: u32, second: u32) -> Option<u64> {
    codes
        .windows(2)
        .find(|pair| pair[0].1 == first && pair[1].1 == second && pair[1].0 == pair[0].0 + 1)
        .map(|pair| pair[0].0)
}

/// Whether a token waits to be confirmed or is in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotpStatus {
    /// Enrollment began and was not confirmed yet.
    Pending,
    /// In use: its codes are accepted at sign-in.
    Active,
}

impl HotpStatus {
    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
        }
    }

    /// Reads a stored name.
    #[must_use]
    pub fn parse(stored: &str) -> Option<Self> {
        match stored {
            "pending" => Some(Self::Pending),
            "active" => Some(Self::Active),
            _ => None,
        }
    }
}

/// How a token came to be in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotpOrigin {
    /// The person enrolled it on their security page.
    Enrolled,
    /// An operator imported a hardware token's secret.
    Imported,
}

impl HotpOrigin {
    /// The stored name, and what the event of its putting in use says.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enrolled => "enrolled",
            Self::Imported => "imported",
        }
    }

    /// Reads a stored name.
    #[must_use]
    pub fn parse(stored: &str) -> Option<Self> {
        match stored {
            "enrolled" => Some(Self::Enrolled),
            "imported" => Some(Self::Imported),
            _ => None,
        }
    }
}

/// Everything stored about an HOTP token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotpSnapshot {
    /// Identifies it.
    pub id: HotpId,
    /// The user it belongs to.
    pub user_id: UserId,
    /// Pending or active.
    pub status: HotpStatus,
    /// The secret, sealed for the tenant and [`SEALING_PURPOSE`].
    pub sealed_secret: SealedSecret,
    /// How many digits it shows.
    pub digits: HotpDigits,
    /// The next counter expected. Only ever raised.
    pub next_counter: u64,
    /// Enrolled or imported.
    pub origin: HotpOrigin,
    /// When enrollment began, or the token was imported.
    pub created_at: Timestamp,
    /// When it was confirmed; empty while pending.
    pub confirmed_at: Option<Timestamp>,
    /// When a code was last accepted.
    pub last_used_at: Option<Timestamp>,
}

/// A user's HOTP token, or an enrollment of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hotp {
    state: HotpSnapshot,
}

impl Hotp {
    /// A new enrollment of a secret already sealed, waiting to be
    /// confirmed, with the counter 0 and six digits.
    #[must_use]
    pub fn begin(user_id: UserId, sealed_secret: SealedSecret, now: Timestamp) -> Self {
        Self {
            state: HotpSnapshot {
                id: HotpId::generate(),
                user_id,
                status: HotpStatus::Pending,
                sealed_secret,
                digits: HotpDigits::Six,
                next_counter: 0,
                origin: HotpOrigin::Enrolled,
                created_at: now,
                confirmed_at: None,
                last_used_at: None,
            },
        }
    }

    /// A token an operator imported, in use at once.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` with `credential.hotp_counter_invalid` when the
    /// counter is larger than [`LARGEST_COUNTER`].
    pub fn import(
        user_id: UserId,
        sealed_secret: SealedSecret,
        digits: HotpDigits,
        counter: u64,
        now: Timestamp,
    ) -> Result<(Self, HotpEvent), DomainError> {
        if counter > LARGEST_COUNTER {
            return Err(DomainError::invalid(
                "credential.hotp_counter_invalid",
                "the counter of an HOTP token is too large",
            ));
        }
        let token = Self {
            state: HotpSnapshot {
                id: HotpId::generate(),
                user_id,
                status: HotpStatus::Active,
                sealed_secret,
                digits,
                next_counter: counter,
                origin: HotpOrigin::Imported,
                created_at: now,
                confirmed_at: Some(now),
                last_used_at: None,
            },
        };
        let event = HotpEvent::Enrolled {
            user_id,
            how: HotpOrigin::Imported.as_str(),
        };
        Ok((token, event))
    }

    /// Rebuilds one read from storage.
    #[must_use]
    pub const fn from_snapshot(state: HotpSnapshot) -> Self {
        Self { state }
    }

    /// What is stored.
    #[must_use]
    pub const fn snapshot(&self) -> &HotpSnapshot {
        &self.state
    }

    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> HotpId {
        self.state.id
    }

    /// Whether an enrollment can still be confirmed at `now`.
    #[must_use]
    pub fn can_be_confirmed_at(&self, now: Timestamp) -> bool {
        self.state.status == HotpStatus::Pending
            && now < self.state.created_at + ENROLLMENT_LIFETIME
    }

    /// The counters a single code is looked for over: the stored one and
    /// the nine after it.
    #[must_use]
    pub fn look_ahead(&self) -> std::ops::Range<u64> {
        self.state.next_counter..self.state.next_counter.saturating_add(LOOK_AHEAD)
    }

    /// The counters two codes in a row are looked for over: the first of
    /// the pair is one of the thousand from the stored one, and the second
    /// the counter after it.
    #[must_use]
    pub fn resynchronization_window(&self) -> std::ops::Range<u64> {
        self.state.next_counter
            ..self
                .state
                .next_counter
                .saturating_add(RESYNCHRONIZATION_WINDOW + 1)
    }

    /// Puts a pending enrollment in use, with the counter after the code
    /// that confirmed it as the next one expected.
    pub fn confirm(&mut self, used: u64, now: Timestamp) -> HotpEvent {
        self.state.status = HotpStatus::Active;
        self.state.confirmed_at = Some(now);
        self.state.next_counter = used.saturating_add(1).max(self.state.next_counter);
        self.state.last_used_at = Some(now);
        HotpEvent::Enrolled {
            user_id: self.state.user_id,
            how: self.state.origin.as_str(),
        }
    }
}

/// What a person is given once, when enrollment begins.
pub struct HotpEnrollment {
    id: HotpId,
    secret: Secret<String>,
    address: Secret<String>,
}

impl HotpEnrollment {
    /// Writes the secret of the enrollment `id` in the forms an
    /// application or a programmable token reads: Base32, and an
    /// `otpauth://hotp/` address naming the issuer and the account, with
    /// the counter 0.
    #[must_use]
    pub fn new(id: HotpId, secret: &[u8], issuer: &str, account: &str) -> Self {
        let encoded = base32(secret);
        let label = format!("{}:{}", escape(issuer), escape(account));
        let address = format!(
            "otpauth://hotp/{label}?secret={encoded}&issuer={}&algorithm=SHA1&digits=6&counter=0",
            escape(issuer)
        );
        Self {
            id,
            secret: Secret::from(encoded),
            address: Secret::from(address),
        }
    }

    /// The enrollment this is the secret of.
    #[must_use]
    pub const fn id(&self) -> HotpId {
        self.id
    }

    /// The secret in Base32, for typing into an application by hand.
    #[must_use]
    pub fn secret(&self) -> &str {
        self.secret.expose()
    }

    /// The `otpauth://hotp/` address, for a QR code.
    #[must_use]
    pub fn address(&self) -> &str {
        self.address.expose()
    }
}

impl fmt::Debug for HotpEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HotpEnrollment([REDACTED])")
    }
}

/// An event about a user's HOTP token. Never carries the secret, a code
/// or a counter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum HotpEvent {
    /// A token was put in use.
    Enrolled {
        /// The user.
        user_id: UserId,
        /// `enrolled` or `imported`.
        how: &'static str,
    },
    /// A token was brought back by two codes in a row.
    Resynchronized {
        /// The user.
        user_id: UserId,
        /// How many counters were passed over.
        passed_over: u64,
    },
    /// A token was removed.
    Removed {
        /// The user.
        user_id: UserId,
    },
}

impl DomainEvent for HotpEvent {
    fn event_type(&self) -> &'static str {
        match self {
            Self::Enrolled { .. } => "credential.hotp_enrolled",
            Self::Resynchronized { .. } => "credential.hotp_resynchronized",
            Self::Removed { .. } => "credential.hotp_removed",
        }
    }
}

/// Reads the secret of a token as its maker wrote it: in hexadecimal when
/// it holds only hexadecimal digits, otherwise in Base32 (RFC 4648), with
/// spaces, hyphens and padding ignored and letters of either case.
///
/// # Errors
///
/// Returns `Invalid` with `credential.hotp_secret_invalid` when the text is
/// neither.
pub fn read_token_secret(text: &str) -> Result<Vec<u8>, DomainError> {
    let invalid = || {
        DomainError::invalid(
            "credential.hotp_secret_invalid",
            "the secret of an HOTP token is written in hexadecimal or in Base32",
        )
    };
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .collect();
    if cleaned.is_empty() {
        return Err(invalid());
    }
    if cleaned.len().is_multiple_of(2) && cleaned.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return (0..cleaned.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&cleaned[at..at + 2], 16).map_err(|_| invalid()))
            .collect();
    }
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bytes = Vec::with_capacity(cleaned.len() * 5 / 8);
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for letter in cleaned.bytes() {
        let value = ALPHABET
            .iter()
            .position(|known| *known == letter.to_ascii_uppercase())
            .ok_or_else(invalid)?;
        buffer = (buffer << 5) | u32::try_from(value).map_err(|_| invalid())?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from((buffer >> bits) & 0xff).map_err(|_| invalid())?);
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_read_in_hexadecimal_or_in_base32() {
        // RFC 4226's secret, "12345678901234567890", both ways.
        let expected = b"12345678901234567890".to_vec();
        assert_eq!(
            read_token_secret("3132333435363738393031323334353637383930\n").expect("hex"),
            expected
        );
        assert_eq!(
            read_token_secret("GEZDGNBV GY3TQOJQ GEZDGNBV GY3TQOJQ").expect("base32"),
            expected
        );
        assert_eq!(
            read_token_secret("gezdgnbvgy3tqojqgezdgnbvgy3tqojq====").expect("lower case"),
            expected
        );
        for bad in ["", "  ", "not a secret!", "GEZDGNBV1"] {
            assert_eq!(
                read_token_secret(bad).expect_err(bad).code(),
                "credential.hotp_secret_invalid"
            );
        }
    }

    /// RFC 4226, appendix D: the HMAC-SHA-1 values of counters 0 and 1
    /// under the secret "12345678901234567890".
    const MAC_0: [u8; 20] = [
        0xcc, 0x93, 0xcf, 0x18, 0x50, 0x8d, 0x94, 0x93, 0x4c, 0x64, 0xb6, 0x5d, 0x8b, 0xa7, 0x66,
        0x7f, 0xb7, 0xcd, 0xe4, 0xb0,
    ];
    const MAC_1: [u8; 20] = [
        0x75, 0xa4, 0x8a, 0x19, 0xd4, 0xcb, 0xe1, 0x00, 0x64, 0x4e, 0x8a, 0xc1, 0x39, 0x7e, 0xea,
        0x74, 0x7a, 0x2d, 0x33, 0xab,
    ];

    #[test]
    fn the_truncation_gives_the_test_codes_of_rfc_4226() {
        assert_eq!(code_from_mac(&MAC_0, HotpDigits::Six), 755_224);
        assert_eq!(code_from_mac(&MAC_1, HotpDigits::Six), 287_082);
        // Eight digits keep two more of the same number.
        assert_eq!(code_from_mac(&MAC_0, HotpDigits::Eight), 84_755_224);
    }

    #[test]
    fn a_code_has_the_digits_of_its_token_and_spaces_do_not_count() {
        assert_eq!(parse_code("755 224", HotpDigits::Six), Some(755_224));
        assert_eq!(parse_code("000001", HotpDigits::Six), Some(1));
        assert_eq!(parse_code("75522", HotpDigits::Six), None);
        assert_eq!(parse_code("84755224", HotpDigits::Six), None);
        assert_eq!(parse_code("8475 5224", HotpDigits::Eight), Some(84_755_224));
        assert_eq!(parse_code("755224", HotpDigits::Eight), None);
        assert_eq!(parse_code("75522a", HotpDigits::Six), None);
        assert_eq!(parse_code("", HotpDigits::Six), None);
    }

    #[test]
    fn only_six_and_eight_digits_exist() {
        assert_eq!(HotpDigits::from_count(6).expect("six"), HotpDigits::Six);
        assert_eq!(HotpDigits::from_count(8).expect("eight"), HotpDigits::Eight);
        for count in [0, 5, 7, 9, 10] {
            assert_eq!(
                HotpDigits::from_count(count).expect_err("refused").code(),
                "credential.hotp_digits_invalid"
            );
        }
    }

    #[test]
    fn the_first_match_is_found_whichever_counter_it_is() {
        let codes = [(5, 11), (6, 22), (7, 33), (8, 22)];
        assert_eq!(first_match(&codes, 11), Some(5));
        assert_eq!(first_match(&codes, 22), Some(6));
        assert_eq!(first_match(&codes, 44), None);
    }

    #[test]
    fn a_pair_is_two_codes_of_counters_in_a_row() {
        let codes = [(5, 11), (6, 22), (7, 11), (8, 33)];
        assert_eq!(first_pair(&codes, 11, 22), Some(5));
        assert_eq!(first_pair(&codes, 11, 33), Some(7));
        assert_eq!(first_pair(&codes, 22, 11), Some(6));
        assert_eq!(first_pair(&codes, 22, 33), None);
        assert_eq!(first_pair(&codes, 33, 11), None);
    }

    #[test]
    fn the_windows_start_at_the_stored_counter() {
        let mut token = Hotp::begin(
            UserId::generate(),
            SealedSecret::from_stored(vec![1]),
            Timestamp::UNIX_EPOCH,
        );
        assert_eq!(token.look_ahead(), 0..10);
        assert_eq!(token.resynchronization_window(), 0..1_001);
        token.confirm(4, Timestamp::UNIX_EPOCH);
        assert_eq!(token.snapshot().next_counter, 5);
        assert_eq!(token.look_ahead(), 5..15);
    }

    #[test]
    fn an_enrollment_waits_ten_minutes() {
        let start = Timestamp::UNIX_EPOCH;
        let mut token = Hotp::begin(
            UserId::generate(),
            SealedSecret::from_stored(vec![1]),
            start,
        );
        assert!(token.can_be_confirmed_at(start + Duration::minutes(9)));
        assert!(!token.can_be_confirmed_at(start + ENROLLMENT_LIFETIME));
        let event = token.confirm(0, start);
        assert_eq!(event.event_type(), "credential.hotp_enrolled");
        assert!(!token.can_be_confirmed_at(start));
    }

    #[test]
    fn an_imported_token_is_in_use_with_its_counter() {
        let user = UserId::generate();
        let (token, event) = Hotp::import(
            user,
            SealedSecret::from_stored(vec![1]),
            HotpDigits::Eight,
            42,
            Timestamp::UNIX_EPOCH,
        )
        .expect("imported");
        assert_eq!(token.snapshot().status, HotpStatus::Active);
        assert_eq!(token.snapshot().next_counter, 42);
        assert_eq!(token.snapshot().origin, HotpOrigin::Imported);
        assert_eq!(
            event,
            HotpEvent::Enrolled {
                user_id: user,
                how: "imported"
            }
        );
        assert_eq!(
            Hotp::import(
                user,
                SealedSecret::from_stored(vec![1]),
                HotpDigits::Six,
                LARGEST_COUNTER + 1,
                Timestamp::UNIX_EPOCH,
            )
            .expect_err("too large")
            .code(),
            "credential.hotp_counter_invalid"
        );
    }

    #[test]
    fn the_address_names_the_issuer_the_account_and_the_counter() {
        let enrollment = HotpEnrollment::new(
            HotpId::generate(),
            b"12345678901234567890",
            "Acme Inc",
            "ana@example.com",
        );
        assert_eq!(enrollment.secret(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(
            enrollment.address(),
            "otpauth://hotp/Acme%20Inc:ana%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme%20Inc&algorithm=SHA1&digits=6&counter=0"
        );
        assert_eq!(format!("{enrollment:?}"), "HotpEnrollment([REDACTED])");
    }

    #[test]
    fn events_carry_no_secret_and_no_counter() {
        let user = UserId::generate();
        let json = serde_json::to_value(HotpEvent::Resynchronized {
            user_id: user,
            passed_over: 37,
        })
        .expect("json");
        assert_eq!(
            json,
            serde_json::json!({ "user_id": user, "passed_over": 37 })
        );
    }
}
