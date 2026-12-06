//! Authenticators: what performs one step of a flow.
//!
//! This trait is the context's extension point. The built-in
//! authenticators live in this context; federation and plugins add theirs
//! by implementing it.

use crate::domain::enrollment::{BegunEnrollment, Enrolled};
use crate::domain::transaction::AuthTransaction;
use hodor_kernel::{DomainError, Secret, TenantContext, UserId};

/// The kind of evidence a step provides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Factor {
    /// Something the person knows, such as a password.
    Knowledge,
    /// Something the person has, such as a phone or a security key.
    Possession,
    /// Something the person is, such as a fingerprint.
    Inherence,
}

/// What an authenticator contributes to a flow. Used to check a flow
/// before it runs and to work out the assurance of a completed sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatorTraits {
    /// Whether the step establishes who is trying to sign in.
    pub identifies: bool,
    /// The kind of evidence the step provides, if it proves anything.
    pub factor: Option<Factor>,
    /// A second kind of evidence the same step provides, if any: a passkey
    /// is something the person has, unlocked by something they know or
    /// are.
    pub second_factor: Option<Factor>,
    /// The name recorded in the session for a satisfied step, if any.
    pub method: Option<&'static str>,
}

/// What was submitted to an alternative: named values that only its
/// authenticator understands, such as the code an identity provider sent
/// back. Every value is treated as a secret.
#[derive(Debug)]
pub struct ExternalInput {
    /// The key of the alternative this is for.
    pub step: String,
    /// The values, by name.
    pub fields: Vec<(String, Secret<String>)>,
}

impl ExternalInput {
    /// The value of a field, if it was submitted.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&Secret<String>> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value)
    }
}

/// What a person submitted for a step.
#[derive(Debug)]
pub enum StepInput {
    /// The login identifier, as typed.
    Identifier(String),
    /// The password, as typed.
    Password(Secret<String>),
    /// A code of the person's authenticator application, as typed.
    Totp(Secret<String>),
    /// One of the person's recovery codes, as typed.
    RecoveryCode(Secret<String>),
    /// What an alternative needs, in its own terms.
    External(ExternalInput),
}

impl StepInput {
    /// The key of the step this input is for.
    #[must_use]
    pub fn step_key(&self) -> &str {
        match self {
            Self::Identifier(_) => "identifier",
            Self::Password(_) => "password",
            Self::Totp(_) => "totp",
            Self::RecoveryCode(_) => "recovery_code",
            Self::External(input) => &input.step,
        }
    }
}

/// The answer of an authenticator.
#[derive(Debug, Clone)]
pub enum StepOutcome {
    /// The step established who is trying to sign in.
    ///
    /// `candidate` is empty when the identifier belongs to nobody. The
    /// flow continues in the same way, so that the person signing in
    /// cannot tell.
    Identified {
        /// The user the identifier belongs to, if any.
        candidate: Option<UserId>,
        /// A digest of the normalized identifier, for counting attempts.
        identifier_key: [u8; 32],
    },
    /// The step proved the candidate's identity by this authenticator's
    /// factor.
    Proven,
    /// The step proved the candidate's identity with a password marked
    /// temporary: the sign-in goes on through its other steps, and then
    /// waits for a new password before it completes. Only a step may
    /// answer this, never an alternative.
    ProvenWithTemporaryPassword,
    /// The step established who is signing in and proved it, at once.
    /// Only an alternative may answer this.
    Authenticated {
        /// The user who signed in.
        user: UserId,
    },
    /// The step put a new second factor in use for the candidate, which
    /// proves it from now on, and made the recovery codes that come with
    /// it. Only a step may answer this, never an alternative.
    Enrolled(Enrolled),
    /// The step was not satisfied. No reason is given, on purpose.
    Rejected,
}

/// A challenge a step asked for: what is kept in the transaction until the
/// step is submitted, and what the browser needs.
#[derive(Debug, Clone, PartialEq)]
pub struct StepChallenge {
    /// Kept in the transaction and handed back to the authenticator with
    /// the answer. Used once. `None` for an authenticator that keeps what
    /// it asked for elsewhere, under rules of its own, such as a code sent
    /// by email.
    pub challenge: Option<[u8; 32]>,
    /// What the enrollment step began, kept in the transaction in place of
    /// anything it began before. A rejection does not spend it. `None` for
    /// every other step.
    pub enrollment: Option<BegunEnrollment>,
    /// What the browser needs to answer, in the authenticator's own terms.
    pub options: serde_json::Value,
}

/// Performs one step of a flow.
#[async_trait::async_trait]
pub trait Authenticator: Send + Sync {
    /// The name flows use to refer to this authenticator.
    fn kind(&self) -> &'static str;

    /// What this authenticator contributes.
    fn traits(&self) -> AuthenticatorTraits;

    /// Performs the step for the given transaction.
    ///
    /// # Errors
    ///
    /// Returns an error when the step could not be performed at all, for
    /// example because of too many attempts or an unavailable dependency.
    /// A wrong secret is not an error: it is [`StepOutcome::Rejected`].
    async fn perform(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
        input: &StepInput,
    ) -> Result<StepOutcome, DomainError>;

    /// Whether the person signing in has the means to perform this step,
    /// such as an authenticator application they enrolled. Asked only for
    /// steps that are not required, which come after the person has been
    /// identified and has proved a first factor.
    ///
    /// An authenticator with nothing to enroll keeps the default: the
    /// means are always there.
    ///
    /// # Errors
    ///
    /// Returns an error when the answer could not be found, for example
    /// because a dependency is unavailable.
    async fn has_means(
        &self,
        _tenant: &TenantContext,
        _transaction: &AuthTransaction,
    ) -> Result<bool, DomainError> {
        Ok(true)
    }

    /// Whether a satisfied step resists phishing: a key held by the person
    /// answered a challenge bound to this tenant's address, so that what
    /// someone tricked out of the person cannot be replayed. Most
    /// authenticators keep the default: they do not.
    fn resists_phishing(&self) -> bool {
        false
    }

    /// Makes the challenge this step's answer must be to, for a step that
    /// can check an answer only to a question it asked. The engine keeps
    /// the challenge in the transaction, when there is one to keep, and
    /// `perform` finds it there.
    ///
    /// `asked` holds what the person gave with the request, by name, such
    /// as the address a code is to be sent to; for most authenticators it
    /// is empty and they ignore it.
    ///
    /// An authenticator that needs no challenge keeps the default: `None`.
    ///
    /// # Errors
    ///
    /// Returns an error when the challenge could not be made, for example
    /// because a dependency is unavailable or too much was asked.
    async fn challenge(
        &self,
        _tenant: &TenantContext,
        _transaction: &AuthTransaction,
        _asked: &ExternalInput,
    ) -> Result<Option<StepChallenge>, DomainError> {
        Ok(None)
    }

    /// Whether the tenant offers this authenticator. Asked of alternatives
    /// only: one the tenant does not offer is neither listed for the pages
    /// nor accepted. Most authenticators keep the default: always.
    ///
    /// # Errors
    ///
    /// Returns an error when the tenant's settings could not be read.
    async fn offered(&self, _tenant: &TenantContext) -> Result<bool, DomainError> {
        Ok(true)
    }

    /// Whether an answer submitted to this alternative while the tenant
    /// does not offer it is still given to the authenticator, which
    /// rejects it itself and records why, rather than refused as not
    /// offered. The identity providers' authenticator does: a person who
    /// left for a provider the tenant has since disabled, or who brings
    /// another tenant's answer, is told their sign-in was rejected, as
    /// for any other answer the provider's checks refuse.
    fn rejects_when_not_offered(&self) -> bool {
        false
    }
}
