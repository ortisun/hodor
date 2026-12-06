//! The authentication context.
//!
//! Decides whether someone has proved who they are: runs a sign-in from
//! the first step to the moment a session starts. It owns the procedure,
//! not the users, credentials or sessions.
//!
//! The specification is `docs/architecture/contexts/authentication.md`;
//! this crate follows it.

mod application;
mod domain;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

/// What other crates may use from this context.
pub mod api {
    pub use crate::application::account::{AccountRequest, AccountService, OwnPasswordChange};
    pub use crate::application::authenticators::{
        HotpAuthenticator, IdentifierAuthenticator, PasskeyAuthenticator, PasswordAuthenticator,
        RecoveryCodeAuthenticator, TotpAuthenticator, WebAuthnAuthenticator,
    };
    pub use crate::application::email::{EmailAuthenticator, EmailSignInPorts};
    pub use crate::application::enrollment::EnrollmentAuthenticator;
    pub use crate::application::factors::{
        FactorService, Factors, PhoneFactor, RECENT_SIGN_IN, RegisteredKey, Remover,
        recent_sign_in_required, recent_sign_in_until, signed_in_recently,
    };
    pub use crate::application::guard::AttemptGuard;
    pub use crate::application::invitations::{
        InvitationContexts, InvitationDescription, InvitationService,
    };
    pub use crate::application::ports::{
        AttemptStore, EmailSignInStore, RoutingQuestion, SignInCompletion, SignInRouting,
        TextMessageCodeStore, TransactionStore, VerificationTokenStore,
    };
    pub use crate::application::service::{
        AuthenticationService, NEW_PASSWORD, ProvenSignIn, SignIn, SignInOrigin, StartedSignIn,
        StepUp, StepUpRequest,
    };
    pub use crate::application::text_message::{
        PhoneNumberConfirmed, PhoneNumberService, TextMessageAuthenticator, TextMessagePorts,
    };
    pub use crate::domain::attempt::{AttemptCounter, AttemptSubject, LockoutRules};
    pub use crate::domain::authenticator::{
        Authenticator, AuthenticatorTraits, ExternalInput, Factor, StepChallenge, StepInput,
        StepOutcome,
    };
    pub use crate::domain::email::{
        EmailMethod, EmailSecret, EmailSecretHash, EmailSignIn, EmailSignInSnapshot, EmailUse,
    };
    pub use crate::domain::engine::{FlowEngine, Progress, Submitted, method_not_offered};
    pub use crate::domain::enrollment::{BegunEnrollment, Enrolled, EnrollmentKind};
    pub use crate::domain::event::AuthenticationEvent;
    pub use crate::domain::flow::{AuthFlow, Condition, FlowStep, Requirement};
    pub use crate::domain::text_message::{
        TextMessageCode, TextMessageCodeHash, TextMessageCodeId, TextMessageCodeSnapshot,
        TextMessagePurpose, TextMessageUse, number_hint,
    };
    pub use crate::domain::transaction::{
        AuthTransaction, TransactionId, TransactionSnapshot, TransactionState, TransactionStatus,
    };
    pub use crate::domain::verification::{
        TokenPurpose, VerificationSecret, VerificationToken, VerificationTokenHash,
        VerificationTokenId, VerificationTokenSnapshot,
    };
}
