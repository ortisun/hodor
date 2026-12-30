//! The credential context.
//!
//! Owns what a user proves their identity with, and answers one kind of
//! question: is this the right secret for this user? It does not decide
//! whether a sign-in succeeds.
//!
//! The specification is `docs/architecture/contexts/credential.md`; this
//! crate follows it.

mod application;
mod domain;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

/// What other crates may use from this context.
pub mod api {
    pub use crate::application::access_tokens::{AccessTokenService, AccessTokenStore};
    pub use crate::application::api_keys::{ApiKeyService, ApiKeyStore};
    pub use crate::application::hotp::{
        HotpCheck, HotpService, HotpStore, hotp_code, hotp_not_found,
    };
    pub use crate::application::ports::{
        BreachedPasswords, PasswordHasher, PasswordStore, PasswordVerification,
    };
    pub use crate::application::recovery_codes::{
        RecoveryCodeCheck, RecoveryCodeService, RecoveryCodeStore,
    };
    pub use crate::application::service::{CredentialService, NewPassword, PasswordCheck};
    pub use crate::application::totp::{HmacSha1, TotpCheck, TotpService, TotpStore, totp_code_at};
    pub use crate::application::webauthn::{
        AssertionChallenge, BegunRegistration, PersonNames, WebAuthnService, WebAuthnStore,
    };
    pub use crate::domain::access_token::{
        AccessToken, AccessTokenEvent, AccessTokenHash, AccessTokenId, AccessTokenSecret,
        AccessTokenSnapshot,
    };
    pub use crate::domain::api_key::{
        API_KEY_PREFIX, ApiKey, ApiKeyEvent, ApiKeyHash, ApiKeyId, ApiKeySecret, ApiKeySettings,
        ApiKeySnapshot, ApiKeyStatus, DEFAULT_API_KEY_LIFETIME, DEFAULT_API_KEY_OVERLAP,
        KeyApplicationId, LAST_USE_PRECISION, LONGEST_API_KEY_LIFETIME, LONGEST_API_KEY_OVERLAP,
        MAX_API_KEY_SCOPES, MAX_API_KEYS, REVOKED_BY_ADMINISTRATOR, SHORTEST_API_KEY_LIFETIME,
        looks_like_api_key,
    };
    pub use crate::domain::event::PasswordEvent;
    pub use crate::domain::hotp::{
        ENROLLMENT_LIFETIME as HOTP_ENROLLMENT_LIFETIME, Hotp, HotpDigits, HotpEnrollment,
        HotpEvent, HotpId, HotpOrigin, HotpSnapshot, HotpStatus,
        LARGEST_COUNTER as HOTP_LARGEST_COUNTER,
        LONGEST_IMPORTED_SECRET as HOTP_LONGEST_IMPORTED_SECRET, LOOK_AHEAD as HOTP_LOOK_AHEAD,
        RESYNCHRONIZATION_WINDOW as HOTP_RESYNCHRONIZATION_WINDOW,
        SEALING_PURPOSE as HOTP_SEALING_PURPOSE,
        SHORTEST_IMPORTED_SECRET as HOTP_SHORTEST_IMPORTED_SECRET, read_token_secret,
    };
    pub use crate::domain::password::{
        HistoricHash, MAX_PASSWORD_BYTES, PasswordHash, PasswordRecord, PasswordRules,
        breach_check_unavailable, check_acceptable, password_breached,
    };
    pub use crate::domain::recovery_code::{
        CODE_CHARACTERS as RECOVERY_CODE_CHARACTERS, CODES_PER_SET as RECOVERY_CODES_PER_SET,
        RecoveryCodeEvent, RecoveryCodeSet, RecoveryCodeSetId, RecoveryCodes,
        read_code as read_recovery_code,
    };
    pub use crate::domain::totp::{
        ENROLLMENT_LIFETIME, SEALING_PURPOSE as TOTP_SEALING_PURPOSE, STEP_SECONDS, Totp,
        TotpEnrollment, TotpEvent, TotpId, TotpSnapshot, TotpStatus,
    };
    pub use crate::domain::webauthn::{
        AssertionResponse, Challenge, CoseAlgorithm, CreationOptions, CredentialDescriptor,
        PendingRegistration, PendingRegistrationSnapshot, RegistrationResponse, RelyingParty,
        RequestOptions, WebAuthnCredential, WebAuthnCredentialId, WebAuthnCredentialSnapshot,
        WebAuthnEvent, WebAuthnRegistrationId, credential_name, user_handle,
    };
}
