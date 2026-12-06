//! Codes by text message: the alternative `text_message_code`, the step
//! `text_message`, and adding a phone number. See
//! `docs/architecture/contexts/authentication.md`, "Codes by text message"
//! and "Adding a phone number", and Decision 0134.
//!
//! Asking is counted three ways before anything is looked up: by the
//! number, by the address, and by the tenant's limited endpoint
//! `text_message`. What is sent is kept apart from the transaction, as the
//! SHA-256 of its code; presenting it is counted with the password's
//! lockout before it is looked at, and one conditional update uses it up
//! once.

use crate::application::account::locale_of;
use crate::application::authenticators::{identifier_key, lockout_rules};
use crate::application::factors::{FactorService, Remover};
use crate::application::guard::AttemptGuard;
use crate::application::ports::{RoutingQuestion, SignInRouting, TextMessageCodeStore};
use crate::application::routing::{Routing, own_ways_allowed};
use crate::domain::authenticator::{
    Authenticator, AuthenticatorTraits, ExternalInput, Factor, StepChallenge, StepInput,
    StepOutcome,
};
use crate::domain::engine::method_not_offered;
use crate::domain::event::AuthenticationEvent;
use crate::domain::text_message::{
    TextMessageCode, TextMessageCodeHash, TextMessagePurpose, TextMessageUse, number_hint,
};
use crate::domain::transaction::AuthTransaction;
use hodor_credential::api::RecoveryCodes;
use hodor_identity::api::{
    IdentifierKind, IdentityService, NormalizedIdentifier, User, phone_number_country_not_allowed,
    phone_number_invalid,
};
use hodor_kernel::{
    Caller, Clock, CorrelationId, Digest, DomainError, ErrorKind, EventEnvelope, EventMetadata,
    RandomSource, TenantContext, UnitOfWork, UnitOfWorkFactory, UserId,
};
use hodor_notification::api::{EnqueueMessage, Locale, Notifier, Template};
use hodor_tenant::api::{
    LimitedEndpoint, LimitedRequest, RequestLimits, TenantService, TextMessagePolicy,
    counted_address,
};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

/// How long the emails that tell a person of a number added or taken are
/// worth sending.
const NOTICE_LIFETIME: time::Duration = time::Duration::hours(24);

/// What the text message alternative, step and verification need.
#[derive(Clone)]
pub struct TextMessagePorts {
    /// Starts units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// Keeps the codes.
    pub codes: Arc<dyn TextMessageCodeStore>,
    /// Whom a number belongs to, and gives it.
    pub identity: IdentityService,
    /// The tenant's policy, lockout rules and name.
    pub tenants: TenantService,
    /// Queues the texts and the emails.
    pub notifier: Notifier,
    /// Counts asking and attempts.
    pub guard: AttemptGuard,
    /// Counts the limited endpoint `text_message`.
    pub limits: RequestLimits,
    /// Hashes codes, numbers and addresses.
    pub digest: Arc<dyn Digest>,
    /// Makes codes.
    pub random: Arc<dyn RandomSource>,
    /// Tells the time.
    pub clock: Arc<dyn Clock>,
    /// The host the sign-in pages are served from, which the last line of
    /// a text binds its code to.
    pub host: String,
}

impl std::fmt::Debug for TextMessagePorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TextMessagePorts")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

fn too_many_attempts(seconds: u32) -> DomainError {
    DomainError::new(
        ErrorKind::RateLimited,
        "authentication.too_many_attempts",
        "too many attempts; try again later",
    )
    .with_retry_after(u64::from(seconds.max(1)))
}

impl TextMessagePorts {
    async fn policy(&self, tenant: &TenantContext) -> Result<TextMessagePolicy, DomainError> {
        Ok(self
            .tenants
            .get(tenant)
            .await?
            .snapshot()
            .settings
            .authentication
            .text_messages
            .clone())
    }

    /// The number typed, normalized, if it is a phone number of a country
    /// the tenant lists. Nothing is counted for a refusal: it says only
    /// what was typed.
    fn number_of(
        typed: &str,
        policy: &TextMessagePolicy,
    ) -> Result<NormalizedIdentifier, DomainError> {
        let phone = NormalizedIdentifier::parse(IdentifierKind::Phone, typed)
            .map_err(|_| phone_number_invalid())?;
        if !policy.allows_country_of(phone.normalized()) {
            return Err(phone_number_country_not_allowed());
        }
        Ok(phone)
    }

    /// The key a number's attempts are counted by, as the identifier step
    /// makes it.
    fn number_key(&self, number: &str) -> [u8; 32] {
        identifier_key(number, self.digest.as_ref())
    }

    /// Counts one asking for a text, by the number, by the address, and by
    /// the tenant's limited endpoint, whoever the number belongs to.
    async fn admit_asking(
        &self,
        tenant: &TenantContext,
        number_key: [u8; 32],
        address: Option<&str>,
    ) -> Result<(), DomainError> {
        let rules = lockout_rules(&self.tenants, tenant).await?;
        self.guard
            .admit_asking_for_a_text(tenant, &rules, number_key, address, Caller::system())
            .await?;
        let address_key = address.map(|address| {
            let counted = address
                .parse::<IpAddr>()
                .map_or_else(|_| address.to_owned(), counted_address);
            self.digest.sha256(counted.as_bytes())
        });
        let admission = self
            .limits
            .admit(
                tenant,
                &LimitedRequest {
                    endpoint: LimitedEndpoint::TextMessage,
                    client_id: None,
                    client_key: None,
                    address_key,
                    correlation_id: CorrelationId::generate(),
                },
            )
            .await?;
        if admission.admitted() {
            Ok(())
        } else {
            Err(too_many_attempts(admission.seconds_left))
        }
    }

    /// Queues the text of `code` for `number`, in the unit of work of the
    /// code, and records it.
    #[allow(clippy::too_many_arguments)]
    async fn queue_text(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: &TenantContext,
        template: Template,
        number: &str,
        code: String,
        locale: Locale,
        expires_at: hodor_kernel::Timestamp,
        sent: (UserId, TextMessagePurpose),
    ) -> Result<(), DomainError> {
        let tenant_name = self
            .tenants
            .get(tenant)
            .await?
            .snapshot()
            .display_name
            .clone();
        let variables: BTreeMap<String, String> = [
            ("code".to_owned(), code),
            ("tenant_name".to_owned(), tenant_name),
            // The tenant's own host when the person is on it, so that a
            // browser offers the code only there.
            (
                "host".to_owned(),
                tenant
                    .host()
                    .map_or_else(|| self.host.clone(), str::to_owned),
            ),
        ]
        .into_iter()
        .collect();
        self.notifier
            .enqueue(
                uow,
                EnqueueMessage {
                    recipient: number.to_owned(),
                    template,
                    locale,
                    variables,
                    expires_at,
                },
            )
            .await?;
        self.record(
            uow,
            Caller::system(),
            &AuthenticationEvent::TextMessageSent {
                user_id: sent.0,
                purpose: sent.1.as_str(),
            },
        )
    }

    /// Queues an email to the person's primary address, if they have one.
    async fn tell_by_email(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: &TenantContext,
        person: &User,
        template: Template,
    ) -> Result<(), DomainError> {
        let Some(address) = person.primary_identifier(IdentifierKind::Email) else {
            return Ok(());
        };
        let tenant_name = self
            .tenants
            .get(tenant)
            .await?
            .snapshot()
            .display_name
            .clone();
        self.notifier
            .enqueue(
                uow,
                EnqueueMessage {
                    recipient: address.value.display().to_owned(),
                    template,
                    locale: locale_of(&[person.snapshot().profile.locale.as_deref()]),
                    variables: BTreeMap::from([("tenant_name".to_owned(), tenant_name)]),
                    expires_at: self.clock.now() + NOTICE_LIFETIME,
                },
            )
            .await?;
        Ok(())
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &AuthenticationEvent,
    ) -> Result<(), DomainError> {
        let metadata = EventMetadata::new(
            uow.tenant().tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.clock.as_ref(),
        );
        uow.record_event(EventEnvelope::new(metadata, event)?);
        Ok(())
    }
}

/// A code by text message in a sign-in: the alternative that signs a
/// person in with their number, or the step after the first factor.
#[derive(Clone)]
pub struct TextMessageAuthenticator {
    purpose: TextMessagePurpose,
    ports: Arc<TextMessagePorts>,
    routing: Routing,
}

impl std::fmt::Debug for TextMessageAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TextMessageAuthenticator")
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}

impl TextMessageAuthenticator {
    /// The kind of the step, its key in the flow the server runs, and the
    /// method recorded for it.
    pub const STEP_KIND: &'static str = "text_message";
    /// The kind of the alternative, its key, and its method.
    pub const SIGN_IN_KIND: &'static str = "text_message_code";

    /// The step `text_message`, after the first factor.
    #[must_use]
    pub fn step(ports: Arc<TextMessagePorts>) -> Self {
        Self {
            purpose: TextMessagePurpose::SecondFactor,
            ports,
            routing: None,
        }
    }

    /// The alternative `text_message_code`, in place of the identifier and
    /// the password.
    #[must_use]
    pub fn sign_in(ports: Arc<TextMessagePorts>) -> Self {
        Self {
            purpose: TextMessagePurpose::SignIn,
            ports,
            routing: None,
        }
    }

    /// Refuses the alternative for a person whose route does not allow
    /// Hodor's own ways, with `authentication.method_not_offered`.
    #[must_use]
    pub fn with_routing(mut self, routing: Arc<dyn SignInRouting>) -> Self {
        self.routing = Some(routing);
        self
    }

    const fn is_step(&self) -> bool {
        matches!(self.purpose, TextMessagePurpose::SecondFactor)
    }

    /// Whether the tenant turned this use on.
    fn turned_on(&self, policy: &TextMessagePolicy) -> bool {
        policy.phone_numbers
            && if self.is_step() {
                policy.second_factor
            } else {
                policy.sign_in
            }
    }

    /// The verified number of the person, if the tenant still lists its
    /// country.
    async fn number_of_person(
        &self,
        tenant: &TenantContext,
        user: UserId,
        policy: &TextMessagePolicy,
    ) -> Result<Option<String>, DomainError> {
        let person = match self.ports.identity.get(tenant, user).await {
            Ok(person) => person,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        Ok(person
            .primary_identifier(IdentifierKind::Phone)
            .map(|phone| phone.value.normalized().to_owned())
            .filter(|number| policy.allows_country_of(number)))
    }

    /// Asking at the step: a code to the person's own number.
    async fn ask_at_step(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
        asked: &ExternalInput,
        policy: &TextMessagePolicy,
    ) -> Result<StepChallenge, DomainError> {
        let ports = &self.ports;
        let Some(user) = transaction.candidate() else {
            return Err(method_not_offered());
        };
        let Some(number) = self.number_of_person(tenant, user, policy).await? else {
            return Err(method_not_offered());
        };
        let address = transaction.snapshot().client.address.as_deref();
        ports
            .admit_asking(tenant, ports.number_key(&number), address)
            .await?;
        let person = ports.identity.get(tenant, user).await?;
        let (code, sent) = TextMessageCode::issue_for_sign_in(
            transaction,
            self.purpose,
            ports.number_key(&number),
            Some(user),
            ports.clock.now(),
            ports.random.as_ref(),
            ports.digest.as_ref(),
        );
        let locale = locale_of(&[
            person.snapshot().profile.locale.as_deref(),
            asked.field("locale").map(|value| value.expose().as_str()),
        ]);
        let mut uow = ports.units_of_work.begin(tenant).await?;
        ports.codes.replace(uow.as_mut(), &code).await?;
        ports
            .queue_text(
                uow.as_mut(),
                tenant,
                Template::SignInCodeText,
                &number,
                sent,
                locale,
                code.snapshot().expires_at,
                (user, self.purpose),
            )
            .await?;
        uow.commit().await?;
        Ok(StepChallenge {
            challenge: None,
            enrollment: None,
            options: serde_json::json!({ "number_hint": number_hint(&number) }),
        })
    }

    /// Asking for the alternative: a code kept for this sign-in whoever
    /// the number belongs to, and texted only to a person who may sign in.
    async fn ask_to_sign_in(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
        asked: &ExternalInput,
        policy: &TextMessagePolicy,
    ) -> Result<StepChallenge, DomainError> {
        let ports = &self.ports;
        let typed = asked
            .field("phone_number")
            .map_or("", |value| value.expose().as_str());
        let number = TextMessagePorts::number_of(typed, policy)?;
        let number = number.normalized();
        let number_key = ports.number_key(number);
        let address = transaction.snapshot().client.address.as_deref();
        ports.admit_asking(tenant, number_key, address).await?;

        let person = ports
            .identity
            .find_by_login(tenant, number)
            .await?
            .filter(User::may_sign_in);
        // A route that keeps the person to a provider refuses the
        // alternative, as it refuses a code by email.
        let email = person
            .as_ref()
            .and_then(|person| person.primary_identifier(IdentifierKind::Email))
            .map(|email| email.value.normalized().to_owned());
        let question = RoutingQuestion {
            address: email.as_deref(),
            application: transaction.application(),
            client_address: address,
        };
        if person.is_some() && !own_ways_allowed(&self.routing, tenant, question).await? {
            return Err(method_not_offered());
        }

        let (code, sent) = TextMessageCode::issue_for_sign_in(
            transaction,
            self.purpose,
            number_key,
            person.as_ref().map(User::id),
            ports.clock.now(),
            ports.random.as_ref(),
            ports.digest.as_ref(),
        );
        let mut uow = ports.units_of_work.begin(tenant).await?;
        ports.codes.replace(uow.as_mut(), &code).await?;
        if let Some(person) = &person {
            let locale = locale_of(&[
                person.snapshot().profile.locale.as_deref(),
                asked.field("locale").map(|value| value.expose().as_str()),
            ]);
            ports
                .queue_text(
                    uow.as_mut(),
                    tenant,
                    Template::SignInCodeText,
                    number,
                    sent,
                    locale,
                    code.snapshot().expires_at,
                    (person.id(), self.purpose),
                )
                .await?;
        }
        uow.commit().await?;
        Ok(StepChallenge {
            challenge: None,
            enrollment: None,
            options: serde_json::json!({}),
        })
    }
}

#[async_trait::async_trait]
impl Authenticator for TextMessageAuthenticator {
    fn kind(&self) -> &'static str {
        if self.is_step() {
            Self::STEP_KIND
        } else {
            Self::SIGN_IN_KIND
        }
    }

    fn traits(&self) -> AuthenticatorTraits {
        if self.is_step() {
            AuthenticatorTraits {
                identifies: false,
                factor: Some(Factor::Possession),
                second_factor: None,
                method: Some(Self::STEP_KIND),
            }
        } else {
            // Counted as a code by email is: something the person knows,
            // so that a second factor after it makes the sign-in
            // multi-factor (Decision 0036).
            AuthenticatorTraits {
                identifies: true,
                factor: Some(Factor::Knowledge),
                second_factor: None,
                method: Some(Self::SIGN_IN_KIND),
            }
        }
    }

    async fn offered(&self, tenant: &TenantContext) -> Result<bool, DomainError> {
        Ok(self.turned_on(&self.ports.policy(tenant).await?))
    }

    /// The step is performed when the tenant uses texts as a second
    /// factor, the person has a number of a country it lists, and no code
    /// by text message signed this sign-in in: one phone counts once.
    async fn has_means(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
    ) -> Result<bool, DomainError> {
        let policy = self.ports.policy(tenant).await?;
        if !self.turned_on(&policy)
            || transaction
                .counted_methods()
                .iter()
                .any(|method| method == Self::SIGN_IN_KIND)
        {
            return Ok(false);
        }
        match transaction.candidate() {
            Some(user) => Ok(self
                .number_of_person(tenant, user, &policy)
                .await?
                .is_some()),
            None => Ok(false),
        }
    }

    async fn challenge(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
        asked: &ExternalInput,
    ) -> Result<Option<StepChallenge>, DomainError> {
        let policy = self.ports.policy(tenant).await?;
        if !self.turned_on(&policy) {
            return Err(method_not_offered());
        }
        let made = if self.is_step() {
            self.ask_at_step(tenant, transaction, asked, &policy)
                .await?
        } else {
            self.ask_to_sign_in(tenant, transaction, asked, &policy)
                .await?
        };
        Ok(Some(made))
    }

    async fn perform(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
        input: &StepInput,
    ) -> Result<StepOutcome, DomainError> {
        let ports = &self.ports;
        if !self.turned_on(&ports.policy(tenant).await?) {
            return Err(method_not_offered());
        }
        let rules = lockout_rules(&ports.tenants, tenant).await?;
        let address = transaction.snapshot().client.address.as_deref();
        let mut uow = ports.units_of_work.begin(tenant).await?;
        let kept = ports
            .codes
            .of_sign_in(uow.as_mut(), transaction.id())
            .await?;
        drop(uow);

        // The step counts by the person, as every second factor; the
        // alternative by the number asked about.
        let counted_by = if self.is_step() {
            transaction.snapshot().identifier_key
        } else {
            kept.as_ref().map(|code| code.snapshot().number_key)
        };
        let Some(counted_by) = counted_by else {
            ports
                .guard
                .admit_address(tenant, &rules, address, Caller::system())
                .await?;
            return Ok(StepOutcome::Rejected);
        };
        ports
            .guard
            .admit(tenant, &rules, counted_by, address, Caller::system())
            .await?;
        if kept.is_none() {
            return Ok(StepOutcome::Rejected);
        }

        let presented = match input {
            StepInput::External(input) => input.field("code").and_then(|value| {
                TextMessageCodeHash::of_presented(value.expose(), ports.digest.as_ref())
            }),
            _ => None,
        };
        let Some(presented) = presented else {
            return Ok(StepOutcome::Rejected);
        };
        let mut uow = ports.units_of_work.begin(tenant).await?;
        let used = ports
            .codes
            .use_up(
                uow.as_mut(),
                transaction.id(),
                self.purpose,
                &presented,
                ports.clock.now(),
            )
            .await?;
        uow.commit().await?;
        match used {
            TextMessageUse::Accepted(user) => {
                if self.is_step() {
                    if transaction.candidate() != Some(user) {
                        return Ok(StepOutcome::Rejected);
                    }
                    ports.guard.succeeded(tenant, counted_by).await?;
                    return Ok(StepOutcome::Proven);
                }
                let may_sign_in = match ports.identity.get(tenant, user).await {
                    Ok(found) => found.may_sign_in(),
                    Err(error) if error.kind() == ErrorKind::NotFound => false,
                    Err(error) => return Err(error),
                };
                if !may_sign_in {
                    return Ok(StepOutcome::Rejected);
                }
                ports.guard.succeeded(tenant, counted_by).await?;
                Ok(StepOutcome::Authenticated { user })
            }
            // Another request of this sign-in is completing it with the
            // same code: storing a rejection now would overwrite it.
            TextMessageUse::AlreadyUsed => Err(DomainError::conflict(
                "authentication.transaction_modified_concurrently",
                "this sign-in was advanced by another request",
            )),
            TextMessageUse::Refused => Ok(StepOutcome::Rejected),
        }
    }
}

/// A phone number confirmed: the number, whether it counts as a second
/// factor in the tenant, and the recovery codes made with it when it is
/// the person's first second factor.
#[derive(Debug)]
pub struct PhoneNumberConfirmed {
    /// The number, in E.164.
    pub phone_number: String,
    /// Whether the tenant uses texts as a second factor.
    pub second_factor: bool,
    /// A new set of recovery codes, shown once.
    pub recovery_codes: Option<RecoveryCodes>,
}

/// A person's own phone number: asking for a code to add one, confirming
/// it, and removing it.
#[derive(Clone, Debug)]
pub struct PhoneNumberService {
    ports: Arc<TextMessagePorts>,
    factors: FactorService,
}

fn verification_not_found() -> DomainError {
    DomainError::not_found(
        "authentication.phone_verification_not_found",
        "no code waits for this person; ask for another",
    )
}

impl PhoneNumberService {
    /// Wires the use cases to the ports of texts and to the person's
    /// factors.
    #[must_use]
    pub const fn new(ports: Arc<TextMessagePorts>, factors: FactorService) -> Self {
        Self { ports, factors }
    }

    async fn require_phone_numbers(
        &self,
        tenant: &TenantContext,
    ) -> Result<TextMessagePolicy, DomainError> {
        let policy = self.ports.policy(tenant).await?;
        if policy.phone_numbers {
            Ok(policy)
        } else {
            Err(method_not_offered())
        }
    }

    /// Texts a code to `typed` that adds it to the person's account, in
    /// place of any code waiting. The answer is the same whether the
    /// number is free or another person's.
    ///
    /// # Errors
    ///
    /// `Forbidden` with `authentication.method_not_offered` when the
    /// tenant has phone numbers off; `Invalid` with
    /// `identity.phone_number_invalid` or
    /// `identity.phone_number_country_not_allowed`; `Conflict` with
    /// `identity.identifier_duplicate` for the person's own number;
    /// `RateLimited` when asking is limited.
    pub async fn ask(
        &self,
        tenant: &TenantContext,
        user: UserId,
        typed: &str,
        locale: Option<&str>,
        address: Option<&str>,
    ) -> Result<(), DomainError> {
        let ports = &self.ports;
        let policy = self.require_phone_numbers(tenant).await?;
        let number = TextMessagePorts::number_of(typed, &policy)?;
        let number = number.normalized();
        let person = ports.identity.get(tenant, user).await?;
        if person
            .primary_identifier(IdentifierKind::Phone)
            .is_some_and(|own| own.value.normalized() == number)
        {
            return Err(DomainError::conflict(
                "identity.identifier_duplicate",
                "this number is already yours",
            ));
        }
        let number_key = ports.number_key(number);
        ports.admit_asking(tenant, number_key, address).await?;
        let (code, sent) = TextMessageCode::issue_for_verification(
            user,
            number,
            number_key,
            ports.clock.now(),
            ports.random.as_ref(),
            ports.digest.as_ref(),
        );
        let locale = locale_of(&[person.snapshot().profile.locale.as_deref(), locale]);
        let mut uow = ports.units_of_work.begin(tenant).await?;
        ports.codes.replace(uow.as_mut(), &code).await?;
        ports
            .queue_text(
                uow.as_mut(),
                tenant,
                Template::PhoneVerificationText,
                number,
                sent,
                locale,
                code.snapshot().expires_at,
                (user, TextMessagePurpose::PhoneVerification),
            )
            .await?;
        uow.commit().await
    }

    /// Makes the number waiting the person's, verified, with the code
    /// texted to it; takes it from another person who held it; tells both
    /// by email; and makes recovery codes when it is the person's first
    /// second factor.
    ///
    /// # Errors
    ///
    /// `NotFound` with `authentication.phone_verification_not_found` when
    /// nothing waits; `Invalid` with
    /// `authentication.phone_verification_code_wrong` for a wrong code,
    /// the fifth of which ends the wait.
    pub async fn confirm(
        &self,
        tenant: &TenantContext,
        user: UserId,
        code: &str,
        caller: Caller,
    ) -> Result<PhoneNumberConfirmed, DomainError> {
        let ports = &self.ports;
        let policy = self.require_phone_numbers(tenant).await?;
        let now = ports.clock.now();
        let mut uow = ports.units_of_work.begin(tenant).await?;
        let waiting = ports
            .codes
            .verification(uow.as_mut(), user)
            .await?
            .filter(|waiting| waiting.waits_at(now))
            .ok_or_else(verification_not_found)?;
        let right = TextMessageCodeHash::of_presented(code, ports.digest.as_ref())
            .is_some_and(|presented| waiting.snapshot().code_hash.matches(&presented));
        if !right {
            ports
                .codes
                .reject_verification(uow.as_mut(), waiting.snapshot().id)
                .await?;
            uow.commit().await?;
            return Err(DomainError::invalid(
                "authentication.phone_verification_code_wrong",
                "this is not the code sent to the number",
            ));
        }
        if !ports
            .codes
            .use_verification(uow.as_mut(), waiting.snapshot().id, now)
            .await?
        {
            return Err(verification_not_found());
        }
        let number = waiting
            .snapshot()
            .phone_number
            .clone()
            .ok_or_else(verification_not_found)?;
        let (person, taken_from) = ports
            .identity
            .give_verified_phone_in(uow.as_mut(), user, &number, caller)
            .await?;
        ports
            .codes
            .drop_verifications_of_number(uow.as_mut(), waiting.snapshot().number_key, user)
            .await?;
        ports
            .tell_by_email(uow.as_mut(), tenant, &person, Template::PhoneNumberAdded)
            .await?;
        if let Some(other) = taken_from {
            let other = ports.identity.get(tenant, other).await?;
            ports
                .tell_by_email(uow.as_mut(), tenant, &other, Template::PhoneNumberRemoved)
                .await?;
        }
        uow.commit().await?;
        let recovery_codes = if policy.second_factor {
            self.factors
                .recovery_codes_if_none(tenant, user, caller)
                .await?
        } else {
            None
        };
        Ok(PhoneNumberConfirmed {
            phone_number: number,
            second_factor: policy.second_factor,
            recovery_codes,
        })
    }

    /// Removes the person's phone number, by the person or by an
    /// administrator. The person may not remove their last second factor
    /// under a policy that requires one.
    ///
    /// # Errors
    ///
    /// `NotFound` with `identity.phone_number_not_found` when they have
    /// none; `Invalid` with `authentication.last_second_factor`.
    pub async fn remove(
        &self,
        tenant: &TenantContext,
        user: UserId,
        by: Remover,
        caller: Caller,
    ) -> Result<(), DomainError> {
        self.factors
            .remove_phone_number(tenant, user, by, caller)
            .await
    }
}
