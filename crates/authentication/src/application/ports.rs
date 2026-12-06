//! What the authentication context needs from storage.

use crate::domain::attempt::{AttemptCounter, AttemptSubject};
use crate::domain::email::{EmailMethod, EmailSecretHash, EmailSignIn, EmailUse};
use crate::domain::text_message::{
    TextMessageCode, TextMessageCodeHash, TextMessageCodeId, TextMessagePurpose, TextMessageUse,
};
use crate::domain::transaction::{AuthTransaction, TransactionId};
use crate::domain::verification::{TokenPurpose, VerificationToken, VerificationTokenHash};
use hodor_kernel::{DomainError, TenantContext, Timestamp, UnitOfWork, UserId};
use uuid::Uuid;

/// Keeps the attempt counters of a tenant. Every method works inside the
/// tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait AttemptStore: Send + Sync {
    /// Loads the counter of a subject, creating an empty one if there is
    /// none, and keeps it to itself until the unit of work ends.
    ///
    /// Two units of work asking for the same subject are served one after
    /// the other. That is what makes the limit exact when many attempts
    /// arrive at once.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        subject: &AttemptSubject,
        now: Timestamp,
    ) -> Result<AttemptCounter, DomainError>;

    /// Stores a counter obtained from [`AttemptStore::lock`] in the same
    /// unit of work.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn save(
        &self,
        uow: &mut dyn UnitOfWork,
        counter: &AttemptCounter,
    ) -> Result<(), DomainError>;

    /// Forgets everything counted against a subject.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn clear(
        &self,
        uow: &mut dyn UnitOfWork,
        subject: &AttemptSubject,
    ) -> Result<(), DomainError>;
}

/// Stores sign-ins in progress. Every method works inside the tenant the
/// unit of work is bound to.
#[async_trait::async_trait]
pub trait TransactionStore: Send + Sync {
    /// Stores a new transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: &AuthTransaction,
    ) -> Result<(), DomainError>;

    /// Loads a transaction of the tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TransactionId,
    ) -> Result<Option<AuthTransaction>, DomainError>;

    /// Stores changes to a transaction loaded earlier.
    ///
    /// The transaction's version must be the one that was loaded. This is
    /// what makes completion happen once: of two requests that try to
    /// complete the same transaction, the second finds a newer version.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` with code
    /// `authentication.transaction_modified_concurrently` if the stored
    /// version differs, and `NotFound` if the tenant has no such
    /// transaction.
    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: &AuthTransaction,
    ) -> Result<(), DomainError>;
}

/// Stores verification tokens. Every method works inside the tenant the
/// unit of work is bound to.
#[async_trait::async_trait]
pub trait VerificationTokenStore: Send + Sync {
    /// Stores a new token.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        token: &VerificationToken,
    ) -> Result<(), DomainError>;

    /// Marks every unused token of the purpose for the email address as
    /// replaced, so that only a token made afterwards is good.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn replace_earlier(
        &self,
        uow: &mut dyn UnitOfWork,
        purpose: TokenPurpose,
        email: &str,
        now: Timestamp,
    ) -> Result<(), DomainError>;

    /// Marks every unused token of the purpose made for the user as
    /// replaced, whatever address it was sent to, so that only a token made
    /// afterwards is good.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn replace_earlier_of_user(
        &self,
        uow: &mut dyn UnitOfWork,
        purpose: TokenPurpose,
        user: UserId,
        now: Timestamp,
    ) -> Result<(), DomainError>;

    /// Loads the token of the tenant with the given hash and purpose,
    /// whether or not it is still good.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &VerificationTokenHash,
        purpose: TokenPurpose,
    ) -> Result<Option<VerificationToken>, DomainError>;

    /// Uses the token up if it is good at `now`, and returns it. Of any
    /// number of calls made at the same moment for one token, exactly one
    /// gets it; the others, and every later call, get nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn use_up(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &VerificationTokenHash,
        purpose: TokenPurpose,
        now: Timestamp,
    ) -> Result<Option<VerificationToken>, DomainError>;
}

/// Keeps what was sent to sign in by email: one code or link per sign-in.
/// Every method works inside the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait EmailSignInStore: Send + Sync {
    /// Stores what was sent for a sign-in, in place of whatever was sent
    /// for it before.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn replace(
        &self,
        uow: &mut dyn UnitOfWork,
        sent: &EmailSignIn,
    ) -> Result<(), DomainError>;

    /// Loads what was sent for a sign-in of the tenant, whether or not it
    /// is still good.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: TransactionId,
    ) -> Result<Option<EmailSignIn>, DomainError>;

    /// Uses up what was sent for a sign-in if it accepts `presented` for
    /// `method` at `now` ([`EmailSignIn::accepts`]). Of any number of calls
    /// made at the same moment with the right secret, exactly one gets
    /// [`EmailUse::Accepted`]; the others get [`EmailUse::AlreadyUsed`].
    /// Anything else is [`EmailUse::Refused`].
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn use_up(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: TransactionId,
        method: EmailMethod,
        presented: &EmailSecretHash,
        now: Timestamp,
    ) -> Result<EmailUse, DomainError>;
}

/// Keeps the codes by text message: one per sign-in, and one verification
/// waiting per person, each in place of the one before.
#[async_trait::async_trait]
pub trait TextMessageCodeStore: Send + Sync {
    /// Stores a code, in place of the code of the same sign-in, or of the
    /// verification the same person was waiting for.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn replace(
        &self,
        uow: &mut dyn UnitOfWork,
        code: &TextMessageCode,
    ) -> Result<(), DomainError>;

    /// Loads the code of a sign-in, whether or not it is still good.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn of_sign_in(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: TransactionId,
    ) -> Result<Option<TextMessageCode>, DomainError>;

    /// Uses up the code of a sign-in if it accepts `presented` for
    /// `purpose` at `now` ([`TextMessageCode::accepts`]). Of any number of
    /// calls made at the same moment with the right code, exactly one gets
    /// [`TextMessageUse::Accepted`]; the others get
    /// [`TextMessageUse::AlreadyUsed`]. Anything else is
    /// [`TextMessageUse::Refused`].
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn use_up(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: TransactionId,
        purpose: TextMessagePurpose,
        presented: &TextMessageCodeHash,
        now: Timestamp,
    ) -> Result<TextMessageUse, DomainError>;

    /// Loads the verification a person waits for, whether or not it is
    /// still good.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn verification(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
    ) -> Result<Option<TextMessageCode>, DomainError>;

    /// Counts one wrong code against the verification `id`, and returns
    /// how many it has now; `None` when it is gone.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn reject_verification(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TextMessageCodeId,
    ) -> Result<Option<u8>, DomainError>;

    /// Uses up the verification `id` if it is still waiting at `now`.
    /// Exactly one of any number of calls made at the same moment gets
    /// `true`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn use_verification(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TextMessageCodeId,
        now: Timestamp,
    ) -> Result<bool, DomainError>;

    /// Removes the verifications that other people wait for of the number
    /// with this key: it was just given to `holder`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn drop_verifications_of_number(
        &self,
        uow: &mut dyn UnitOfWork,
        number_key: [u8; 32],
        holder: UserId,
    ) -> Result<(), DomainError>;
}

/// What a way in asks the routing rules about one sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RoutingQuestion<'a> {
    /// The address the person gave, or what they typed, of which only the
    /// domain after its last `@` counts. `None` before an address is given.
    pub address: Option<&'a str>,
    /// The application the sign-in is made for, if any.
    pub application: Option<Uuid>,
    /// The address the request comes from, if known.
    pub client_address: Option<&'a str>,
}

/// Whether Hodor's own ways, a password, a passkey, a code or a link by
/// email, are allowed for an address, or for none, in a sign-in of an
/// application from an address. Answered by the federation context's
/// routing rules: see `docs/architecture/contexts/federation.md`, "How the
/// server holds the route".
///
/// An answer depends only on the domain of the address, the application,
/// the client address and the tenant's rules, never on whether anyone has
/// the address.
#[async_trait::async_trait]
pub trait SignInRouting: Send + Sync {
    /// Whether the route of `question` allows Hodor's own ways.
    ///
    /// # Errors
    ///
    /// Returns an error if the rules cannot be read.
    async fn own_ways_allowed(
        &self,
        tenant: &TenantContext,
        question: RoutingQuestion<'_>,
    ) -> Result<bool, DomainError>;
}

/// What another context does when a sign-in completes, before its session
/// starts. The federation context answers it, and makes there the link
/// that waited for the sign-in: see `docs/architecture/contexts/
/// federation.md`, "Linking at a sign-in".
#[async_trait::async_trait]
pub trait SignInCompletion: Send + Sync {
    /// The sign-in `transaction` completed as `user`, with `methods`
    /// satisfied, such as `password` and `totp`.
    ///
    /// # Errors
    ///
    /// An error fails the sign-in: no session starts.
    async fn completed(
        &self,
        tenant: &TenantContext,
        transaction: TransactionId,
        user: UserId,
        methods: &[String],
    ) -> Result<(), DomainError>;
}
