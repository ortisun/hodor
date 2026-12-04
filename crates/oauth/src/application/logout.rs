//! The use cases of the end-session endpoint: checking a logout request,
//! and checking again, at the finish, where it sends the person back to.

use crate::application::pairwise::{PairwiseSubjects, session_for, subject_for};
use crate::application::ports::{ApplicationStore, ClientStore};
use crate::application::userinfo::published_keys;
use crate::domain::client::ClientId;
use crate::domain::logout::MAX_ENCRYPTED_HINT_BYTES;
use crate::domain::logout::{
    CurrentSession, KnownSession, LogoutDecision, LogoutParameters, LogoutRequest, ReturnAddress,
    check_id_token_hint, check_request, check_shape, refusal, still_returns,
};
use hodor_kernel::{
    DomainError, JsonWebEncryption, SignatureVerifier, TenantContext, UnitOfWork, UnitOfWorkFactory,
};
use hodor_keys::api::KeyService;
use std::fmt;
use std::sync::Arc;

/// The ports [`LogoutService`] works through.
#[derive(Clone)]
pub struct LogoutPorts {
    /// Starts units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// Stores applications.
    pub applications: Arc<dyn ApplicationStore>,
    /// Stores clients.
    pub clients: Arc<dyn ClientStore>,
    /// Lists the tenant's published keys, to check a hint.
    pub keys: KeyService,
    /// Checks a hint's signature.
    pub verifier: Arc<dyn SignatureVerifier>,
}

impl fmt::Debug for LogoutPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogoutPorts").finish_non_exhaustive()
    }
}

/// The signed ID token an `id_token_hint` holds. A hint that is not of
/// five parts is that token, read as it came. One of five parts is encrypted
/// to the tenant: at most [`MAX_ENCRYPTED_HINT_BYTES`], it is decrypted with
/// the tenant's `keys` through `encryption`, and what it holds is the hint,
/// to be checked as any. Every failure is one refusal, whose reason is for
/// the logs only. See `docs/architecture/contexts/oauth.md`, "An encrypted
/// `id_token_hint`".
pub(crate) async fn opened_hint(
    keys: &KeyService,
    encryption: Option<&dyn JsonWebEncryption>,
    tenant: &TenantContext,
    hint: &str,
) -> Result<String, &'static str> {
    if hint.split('.').count() != 5 {
        return Ok(hint.to_owned());
    }
    if hint.len() > MAX_ENCRYPTED_HINT_BYTES {
        return Err("the encrypted hint is too large");
    }
    let Some(encryption) = encryption else {
        return Err("this service decrypts no hint");
    };
    // A failure of storage is a hint that does not open, as for a request
    // object: the answer must not tell one failure from another.
    let opened = keys
        .decrypt(tenant, encryption, hint)
        .await
        .map_err(|_| "the hint does not decrypt")?;
    String::from_utf8(opened.expose().clone()).map_err(|_| "the hint does not decrypt")
}

/// The use cases of the end-session endpoint.
#[derive(Clone)]
pub struct LogoutService {
    ports: LogoutPorts,
    pairwise: Option<PairwiseSubjects>,
    encryption: Option<Arc<dyn JsonWebEncryption>>,
}

impl fmt::Debug for LogoutService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogoutService").finish_non_exhaustive()
    }
}

/// Why a logout request was refused: the code of Hodor's page, and the
/// reason for the logs when there is more to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogoutRefusal {
    /// The code the page names.
    pub code: &'static str,
    /// What failed, for the logs only.
    pub reason: Option<&'static str>,
}

impl From<&'static str> for LogoutRefusal {
    fn from(code: &'static str) -> Self {
        Self { code, reason: None }
    }
}

impl LogoutService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub const fn new(ports: LogoutPorts) -> Self {
        Self {
            ports,
            pairwise: None,
            encryption: None,
        }
    }

    /// Reads an `id_token_hint` encrypted to the tenant with `encryption`,
    /// the tenant's keys decrypting it. Without it, such a hint is refused
    /// as a hint that does not read.
    #[must_use]
    pub fn with_encrypted_hints(mut self, encryption: Arc<dyn JsonWebEncryption>) -> Self {
        self.encryption = Some(encryption);
        self
    }

    /// Compares the hint of a pairwise client with the pairwise
    /// identifiers of the browser's session through `pairwise`. Without
    /// it, the hint of a pairwise client never ends a session by itself:
    /// the person is asked.
    #[must_use]
    pub fn with_pairwise_subjects(mut self, pairwise: PairwiseSubjects) -> Self {
        self.pairwise = Some(pairwise);
        self
    }

    /// What to do with a checked `request`, given the browser's session
    /// and whether the request came as a form. The hint's `sub` and `sid`
    /// are compared with the person and the session as the hint's client
    /// knows them.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn decide(
        &self,
        tenant: &TenantContext,
        request: &LogoutRequest,
        current: Option<CurrentSession>,
        by_form: bool,
    ) -> Result<LogoutDecision, DomainError> {
        let Some(current) = current else {
            return Ok(request.decide(None, by_form));
        };
        let known = match &request.hint {
            Some(hint) if !by_form => {
                let mut uow = self.ports.units_of_work.begin(tenant).await?;
                let client = self.ports.clients.get(uow.as_mut(), hint.client_id).await?;
                drop(uow);
                // A client gone since the request was checked: the person
                // is asked.
                let Some(client) = client else {
                    return Ok(LogoutDecision::Ask);
                };
                let pairwise = self.pairwise.as_ref();
                let subject = subject_for(pairwise, tenant, &client, current.user_id).await;
                let session = session_for(pairwise, tenant, &client, current.session_id).await;
                match (subject, session) {
                    (Ok(subject), Ok(session)) => KnownSession { subject, session },
                    // A pairwise hint this service cannot compare: the
                    // person is asked.
                    (Err(error), _) | (_, Err(error))
                        if error.code() == "oauth.pairwise_unavailable" =>
                    {
                        return Ok(LogoutDecision::Ask);
                    }
                    (Err(error), _) | (_, Err(error)) => return Err(error),
                }
            }
            _ => KnownSession {
                subject: current.user_id.to_string(),
                session: current.session_id.to_string(),
            },
        };
        Ok(request.decide(Some(&known), by_form))
    }

    async fn load(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ClientId,
    ) -> Result<
        Option<(
            crate::domain::client::Client,
            Option<crate::domain::application::Application>,
        )>,
        DomainError,
    > {
        let Some(client) = self.ports.clients.get(uow, id).await? else {
            return Ok(None);
        };
        let application = self
            .ports
            .applications
            .get(uow, client.application_id())
            .await?;
        Ok(Some((client, application)))
    }

    /// Checks a logout request of the tenant whose issuer is `issuer`.
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage; the inner one is the
    /// refusal, answered with Hodor's own page.
    pub async fn check(
        &self,
        tenant: &TenantContext,
        issuer: &str,
        parameters: &LogoutParameters,
    ) -> Result<Result<LogoutRequest, LogoutRefusal>, DomainError> {
        let named = match check_shape(parameters) {
            Ok(named) => named,
            Err(code) => return Ok(Err(code.into())),
        };
        let hint = match parameters.id_token_hint() {
            None => None,
            Some(token) => {
                let opened =
                    opened_hint(&self.ports.keys, self.encryption.as_deref(), tenant, token).await;
                let keys = published_keys(&self.ports.keys, tenant).await?;
                let checked = opened.and_then(|token| {
                    check_id_token_hint(&token, issuer, &keys, self.ports.verifier.as_ref())
                });
                match checked {
                    Ok(hint) => Some(hint),
                    Err(reason) => {
                        return Ok(Err(LogoutRefusal {
                            code: refusal::ID_TOKEN_HINT_INVALID,
                            reason: Some(reason),
                        }));
                    }
                }
            }
        };
        let wanted = named.or_else(|| hint.as_ref().map(|hint| hint.client_id));
        let loaded = match wanted {
            Some(id) => {
                let mut uow = self.ports.units_of_work.begin(tenant).await?;
                self.load(uow.as_mut(), id).await?
            }
            None => None,
        };
        let client = loaded
            .as_ref()
            .map(|(client, application)| (client, application.as_ref()));
        Ok(check_request(parameters, named, hint, client).map_err(LogoutRefusal::from))
    }

    /// Whether a return address kept while the person was asked still
    /// holds: its client still gets tokens and the address is still one of
    /// the client's.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn still_returns(
        &self,
        tenant: &TenantContext,
        kept: &ReturnAddress,
    ) -> Result<bool, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let loaded = self.load(uow.as_mut(), kept.client_id).await?;
        Ok(still_returns(
            kept,
            loaded
                .as_ref()
                .map(|(client, application)| (client, application.as_ref())),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hodor_kernel::clock::testing::FixedClock;
    use hodor_kernel::encryption::undecryptable;
    use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
    use hodor_kernel::{
        ContentEncryption, EncryptedObject, KeyManagement, RecipientKey, Secret, TenantId,
        Timestamp,
    };
    use hodor_keys::testing::{FakeKeyProvider, InMemoryKeys};

    /// Reads nothing, as for an object encrypted to no key of the tenant.
    struct Nothing;

    impl JsonWebEncryption for Nothing {
        fn encrypt(
            &self,
            _: &[u8],
            _: &RecipientKey,
            _: KeyManagement,
            _: ContentEncryption,
            _: Option<&str>,
        ) -> Result<String, DomainError> {
            Err(undecryptable())
        }
        fn read(&self, _: &str) -> Result<EncryptedObject, DomainError> {
            Err(undecryptable())
        }
        fn open(
            &self,
            _: &EncryptedObject,
            _: Option<&Secret<Vec<u8>>>,
        ) -> Result<Secret<Vec<u8>>, DomainError> {
            Err(undecryptable())
        }
    }

    fn keys() -> KeyService {
        KeyService::new(
            Arc::new(InMemoryUnitOfWorkFactory::default()),
            Arc::new(InMemoryKeys::default()),
            Arc::new(FakeKeyProvider),
            Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH)),
        )
    }

    #[tokio::test]
    async fn a_hint_of_three_parts_is_read_as_it_came() {
        let tenant = TenantContext::assume(TenantId::generate());
        for encryption in [None, Some(&Nothing as &dyn JsonWebEncryption)] {
            assert_eq!(
                opened_hint(&keys(), encryption, &tenant, "a.b.c").await,
                Ok("a.b.c".to_owned())
            );
        }
    }

    #[tokio::test]
    async fn a_hint_of_five_parts_that_cannot_be_opened_is_refused() {
        let tenant = TenantContext::assume(TenantId::generate());
        // Without the layer that decrypts, too large, or not encrypted to
        // the tenant: each refused, never read as a signed hint.
        let too_large = format!("a.b.c.d.{}", "e".repeat(MAX_ENCRYPTED_HINT_BYTES));
        for (encryption, hint) in [
            (None, "a.b.c.d.e"),
            (Some(&Nothing as &dyn JsonWebEncryption), too_large.as_str()),
            (Some(&Nothing as &dyn JsonWebEncryption), "a.b.c.d.e"),
        ] {
            assert!(
                opened_hint(&keys(), encryption, &tenant, hint)
                    .await
                    .is_err()
            );
        }
    }
}
