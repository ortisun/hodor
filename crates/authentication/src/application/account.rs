//! Registration, password recovery, and a person's address and password.
//!
//! Registration, recovery and a change of address are proved through a
//! mailbox: the person asks, receives a link by email and finishes with the
//! token the link carries. See `docs/architecture/contexts/authentication.md`,
//! "Registration and password recovery" and "A person's address and
//! password".

use super::links::address_of;
use crate::application::guard::AttemptGuard;
use crate::application::ports::VerificationTokenStore;
use crate::application::ports::{RoutingQuestion, SignInRouting};
use crate::application::routing::{Routing, own_ways_allowed};
use crate::domain::attempt::LockoutRules;
use crate::domain::engine::method_not_offered;
use crate::domain::event::AuthenticationEvent;
use crate::domain::verification::{
    TokenPurpose, VerificationSecret, VerificationToken, VerificationTokenHash,
};
use hodor_credential::api::{CredentialService, NewPassword, PasswordRules};
use hodor_identity::api::{
    CreateUser, IdentifierKind, IdentityService, NormalizedIdentifier, Profile, StandardClaims,
    User, UserKind,
};
use hodor_kernel::{
    Actor, Caller, Clock, Digest, DomainError, ErrorKind, EventEnvelope, EventMetadata,
    RandomSource, Secret, TenantContext, Timestamp, UnitOfWork, UnitOfWorkFactory, UserId,
};
use hodor_notification::api::{EnqueueMessage, Locale, Notifier, Template};
use hodor_session::api::{SessionId, SessionService};
use hodor_tenant::api::{
    BreachedUnreachable, HostService, RegistrationPolicy, TenantService, TenantSnapshot,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use time::Duration;

/// How long a message without a link is worth sending.
const NOTICE_LIFETIME: Duration = Duration::hours(24);

/// What a person gives when asking to register or to recover a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountRequest<'a> {
    /// The email address, as typed.
    pub email: &'a str,
    /// The language the person reads, if they said.
    pub locale: Option<&'a str>,
    /// Where the request came from, used to limit requests.
    pub address: Option<&'a str>,
}

/// A person's own password, as they change it on the account page.
#[derive(Debug, Clone, Copy)]
pub struct OwnPasswordChange<'a> {
    /// The signed-in person.
    pub user: UserId,
    /// The session that asks, which stays.
    pub session: SessionId,
    /// The password the person has now.
    pub current: &'a Secret<String>,
    /// The password they choose.
    pub new: &'a Secret<String>,
    /// Where the request came from, used to limit attempts.
    pub address: Option<&'a str>,
}

/// The reason sessions end when a person changes their own password.
const PASSWORD_CHANGED: &str = "password_changed";

/// The reason sessions end when an administrator gives a person a
/// temporary password.
const PASSWORD_GIVEN: &str = "password_given";

/// The use cases of registration and password recovery.
#[derive(Clone)]
pub struct AccountService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    tokens: Arc<dyn VerificationTokenStore>,
    identity: IdentityService,
    credentials: CredentialService,
    sessions: SessionService,
    tenants: TenantService,
    notifier: Notifier,
    guard: AttemptGuard,
    digest: Arc<dyn Digest>,
    random: Arc<dyn RandomSource>,
    clock: Arc<dyn Clock>,
    public_url: String,
    /// The port tenants' hosts are answered at, for links to a host.
    host_port: u16,
    /// The tenants' hosts, for the links of messages no browser asked for.
    hosts: Option<HostService>,
    routing: Routing,
}

impl std::fmt::Debug for AccountService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountService")
            .field("public_url", &self.public_url)
            .finish_non_exhaustive()
    }
}

fn invalid_token() -> DomainError {
    DomainError::not_found(
        "authentication.verification_token_invalid",
        "this link no longer works; ask for a new one",
    )
}

fn lockout_rules(tenant: &TenantSnapshot) -> LockoutRules {
    let policy = &tenant.settings.lockout;
    let seconds = |value: u32| Duration::seconds(i64::from(value));
    LockoutRules {
        max_failures: u32::from(policy.max_failures),
        window: seconds(policy.window_seconds),
        first_lockout: seconds(policy.first_lockout_seconds),
        longest_lockout: seconds(policy.longest_lockout_seconds),
    }
}

pub(crate) fn password_rules(tenant: &TenantSnapshot) -> PasswordRules {
    let policy = &tenant.settings.password;
    PasswordRules {
        min_length: policy.min_length,
        max_length: policy.max_length,
        history_depth: policy.history_depth,
        reject_breached: policy.reject_breached,
        refuse_when_unreachable: policy.breached_unreachable == BreachedUnreachable::Refuse,
    }
}

/// Where a link in a message is made: the tenant, whose name the message
/// shows, and the base of the link's address, the address the person asked
/// at or the tenant's host.
#[derive(Clone, Copy)]
struct LinkFrom<'a> {
    settings: &'a TenantSnapshot,
    base: &'a str,
}

/// The link to `page` under `base`. The token goes in the fragment, which a
/// browser never sends to a server: it does not reach access logs or
/// `Referer` headers.
fn link(base: &str, page: &str, secret: &VerificationSecret) -> String {
    format!("{base}/account/{page}#token={}", secret.expose())
}

/// A moment written the same in every language, such as
/// `2026-11-21 14:00 UTC`.
pub(crate) fn written(moment: Timestamp) -> String {
    let moment = moment.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        moment.year(),
        u8::from(moment.month()),
        moment.day(),
        moment.hour(),
        moment.minute()
    )
}

/// The language to write to a person in: the first of the given tags that
/// is a language tag, otherwise English.
pub(crate) fn locale_of(preferences: &[Option<&str>]) -> Locale {
    preferences
        .iter()
        .flatten()
        .find_map(|tag| Locale::parse(tag.trim()).ok())
        .unwrap_or_else(Locale::english)
}

impl AccountService {
    /// Wires the use cases to their ports and to the contexts they ask.
    ///
    /// `public_url` is the address people reach the installation at,
    /// without a path; links in messages start with it.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        tokens: Arc<dyn VerificationTokenStore>,
        identity: IdentityService,
        credentials: CredentialService,
        sessions: SessionService,
        tenants: TenantService,
        notifier: Notifier,
        guard: AttemptGuard,
        digest: Arc<dyn Digest>,
        random: Arc<dyn RandomSource>,
        clock: Arc<dyn Clock>,
        public_url: &str,
    ) -> Self {
        Self {
            units_of_work,
            tokens,
            identity,
            credentials,
            sessions,
            tenants,
            notifier,
            guard,
            digest,
            random,
            clock,
            public_url: public_url.trim_end_matches('/').to_owned(),
            host_port: 443,
            hosts: None,
            routing: None,
        }
    }

    /// The same use cases, writing links to tenants' own hosts: answered at
    /// `port`, and read from `hosts` for a message an administrator asked
    /// for.
    #[must_use]
    pub fn with_tenant_hosts(mut self, hosts: HostService, port: u16) -> Self {
        self.hosts = Some(hosts);
        self.host_port = port;
        self
    }

    /// Refuses registration and recovery asked for an address whose route,
    /// with no application, does not allow Hodor's own ways, with
    /// `authentication.method_not_offered`, nothing sent. Without it,
    /// nothing is routed.
    #[must_use]
    pub fn with_routing(mut self, routing: Arc<dyn SignInRouting>) -> Self {
        self.routing = Some(routing);
        self
    }

    /// Refuses `request` when the route of its address, with no
    /// application, does not allow Hodor's own ways. The answer depends on
    /// the address's domain alone.
    async fn hold_to_route(
        &self,
        tenant: &TenantContext,
        request: &AccountRequest<'_>,
    ) -> Result<(), DomainError> {
        let question = RoutingQuestion {
            address: Some(request.email),
            application: None,
            client_address: request.address,
        };
        if own_ways_allowed(&self.routing, tenant, question).await? {
            Ok(())
        } else {
            Err(method_not_offered())
        }
    }

    /// Asks to register an email address. If it has no account, a link to
    /// finish is sent to it; if it has one, a note saying so. The answer
    /// is the same in both cases, and when the value is not an address.
    ///
    /// # Errors
    ///
    /// Returns `Forbidden` with code `authentication.registration_closed`
    /// if the tenant does not accept registrations, and `RateLimited` if
    /// too much was asked about this address or from this address.
    pub async fn request_registration(
        &self,
        tenant: &TenantContext,
        request: AccountRequest<'_>,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let settings = self.tenants.get(tenant).await?;
        let settings = settings.snapshot();
        if settings.settings.registration != RegistrationPolicy::Open {
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "authentication.registration_closed",
                "this organization does not accept registrations",
            ));
        }
        self.admit(tenant, settings, "registration", &request, caller)
            .await?;
        self.hold_to_route(tenant, &request).await?;
        let Ok(email) = NormalizedIdentifier::parse(IdentifierKind::Email, request.email) else {
            return Ok(());
        };
        let existing = self
            .identity
            .find_by_login(tenant, email.normalized())
            .await?;
        let locale = locale_of(&[request.locale]);
        let now = self.clock.now();

        let mut uow = self.units_of_work.begin(tenant).await?;
        if existing.is_some() {
            let variables = [("tenant_name", settings.display_name.clone())];
            self.enqueue(
                uow.as_mut(),
                email.display(),
                Template::AlreadyRegistered,
                locale,
                &variables,
                now + NOTICE_LIFETIME,
            )
            .await?;
        } else {
            self.send_link(
                uow.as_mut(),
                LinkFrom {
                    settings,
                    base: &self.request_base(tenant, settings),
                },
                TokenPurpose::Registration,
                &email,
                None,
                locale,
            )
            .await?;
        }
        uow.commit().await
    }

    /// Finishes a registration: creates the user, already active and with
    /// the address verified, and sets the password.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` with code
    /// `authentication.verification_token_invalid` if the token is
    /// unknown, used, replaced or expired, or if the address acquired an
    /// account in the meantime. Returns `Invalid` if the password or the
    /// display name is not acceptable; the token stays good.
    pub async fn complete_registration(
        &self,
        tenant: &TenantContext,
        token: &str,
        password: &Secret<String>,
        display_name: Option<String>,
        caller: Caller,
    ) -> Result<UserId, DomainError> {
        let hash = self.hash_of(token)?;
        let found = self
            .good_token(tenant, &hash, TokenPurpose::Registration)
            .await?;
        let email = found.snapshot().email.clone();
        let settings = self.tenants.get(tenant).await?;
        let rules = password_rules(settings.snapshot());

        // Everything that can be refused is checked before the token is
        // used up, so that the person can correct it and try again.
        self.credentials
            .check_password(
                tenant,
                NewPassword {
                    password,
                    rules,
                    own_names: &[email.as_str()],
                },
                caller,
            )
            .await?;
        let display_name = display_name
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty());
        if display_name
            .as_ref()
            .is_some_and(|name| name.chars().count() > Profile::MAX_DISPLAY_NAME_LENGTH)
        {
            return Err(DomainError::invalid(
                "identity.display_name_invalid",
                "a display name has at most 200 characters",
            ));
        }

        self.use_up(tenant, &hash, TokenPurpose::Registration)
            .await?;

        let command = CreateUser {
            kind: UserKind::Human,
            identifiers: vec![(IdentifierKind::Email, email.clone())],
            profile: Profile {
                display_name,
                locale: Some(found.snapshot().locale.clone()),
            },
            confirmed: true,
        };
        let user = self
            .identity
            .create(tenant, command, caller)
            .await
            .map_err(|error| {
                if error.code() == "identity.identifier_taken" {
                    invalid_token()
                } else {
                    error
                }
            })?;
        if let Some(identifier) = user.identifiers().first() {
            self.identity
                .verify_identifier(tenant, user.id(), identifier.id, caller)
                .await?;
        }
        let new = NewPassword {
            password,
            rules,
            own_names: &[email.as_str()],
        };
        self.credentials
            .set_password(tenant, user.id(), new, false, caller)
            .await?;

        // A person who asked several times and then finished starts again
        // from nothing.
        self.guard
            .succeeded(tenant, self.asking_key("registration", &email))
            .await?;

        let mut uow = self.units_of_work.begin(tenant).await?;
        self.record(
            uow.as_mut(),
            caller,
            &AuthenticationEvent::RegistrationCompleted { user_id: user.id() },
        )?;
        uow.commit().await?;
        Ok(user.id())
    }

    /// The signed-in person, for the account page to show their profile.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if the tenant has no such user.
    pub async fn own_profile(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<User, DomainError> {
        self.identity.get(tenant, user).await
    }

    /// Whether the signed-in person has a password, as the account pages
    /// ask before unlinking their last identity of a provider.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn has_password(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<bool, DomainError> {
        self.credentials.has_password(tenant, user).await
    }

    /// Replaces the signed-in person's display name and standard claims,
    /// as the person gives them on the account page. See
    /// `docs/api/interaction-api.md`, "The person's profile".
    ///
    /// # Errors
    ///
    /// What the identity context refuses: `Invalid` with
    /// `identity.display_name_invalid` or `identity.claim_invalid`, and
    /// `Conflict` when the person was changed at the same moment.
    pub async fn change_own_profile(
        &self,
        tenant: &TenantContext,
        user: UserId,
        display_name: Option<String>,
        claims: StandardClaims,
        caller: Caller,
    ) -> Result<User, DomainError> {
        self.identity
            .change_own_profile(tenant, user, display_name, claims, caller)
            .await
    }

    /// Asks to choose a new password. If the address belongs to a user who
    /// may sign in, a link is sent to it. The answer is the same whether
    /// it does or not.
    ///
    /// # Errors
    ///
    /// Returns `RateLimited` if too much was asked about this address or
    /// from this address.
    pub async fn request_recovery(
        &self,
        tenant: &TenantContext,
        request: AccountRequest<'_>,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let settings = self.tenants.get(tenant).await?;
        let settings = settings.snapshot();
        self.admit(tenant, settings, "recovery", &request, caller)
            .await?;
        self.hold_to_route(tenant, &request).await?;
        let Ok(email) = NormalizedIdentifier::parse(IdentifierKind::Email, request.email) else {
            return Ok(());
        };
        let Some(user) = self
            .identity
            .find_by_login(tenant, email.normalized())
            .await?
        else {
            return Ok(());
        };
        if !user.may_sign_in() {
            return Ok(());
        }
        let locale = locale_of(&[user.snapshot().profile.locale.as_deref(), request.locale]);

        let mut uow = self.units_of_work.begin(tenant).await?;
        self.send_link(
            uow.as_mut(),
            LinkFrom {
                settings,
                base: &self.request_base(tenant, settings),
            },
            TokenPurpose::PasswordRecovery,
            &email,
            Some(user.id()),
            locale,
        )
        .await?;
        self.record(
            uow.as_mut(),
            caller,
            &AuthenticationEvent::RecoveryRequested { user_id: user.id() },
        )?;
        uow.commit().await
    }

    /// Finishes a recovery: sets the password, ends every session of the
    /// user and tells the owner of the address.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` with code
    /// `authentication.verification_token_invalid` if the token is
    /// unknown, used, replaced or expired, or if the user may no longer
    /// sign in. Returns `Invalid` if the password is not acceptable; the
    /// token stays good.
    pub async fn reset_password(
        &self,
        tenant: &TenantContext,
        token: &str,
        password: &Secret<String>,
        caller: Caller,
    ) -> Result<UserId, DomainError> {
        let hash = self.hash_of(token)?;
        let found = self
            .good_token(tenant, &hash, TokenPurpose::PasswordRecovery)
            .await?;
        let user_id = found.snapshot().user_id.ok_or_else(invalid_token)?;
        let user = match self.identity.get(tenant, user_id).await {
            Ok(user) if user.may_sign_in() => user,
            Ok(_) => return Err(invalid_token()),
            Err(error) if error.kind() == ErrorKind::NotFound => return Err(invalid_token()),
            Err(error) => return Err(error),
        };
        let settings = self.tenants.get(tenant).await?;
        let settings = settings.snapshot();
        let rules = password_rules(settings);
        let own_names: Vec<&str> = user
            .identifiers()
            .iter()
            .map(|identifier| identifier.value.normalized())
            .collect();

        // Refused before the token is used up, so that the person can
        // choose another password with the same link.
        self.credentials
            .check_new_password(
                tenant,
                user_id,
                NewPassword {
                    password,
                    rules,
                    own_names: &own_names,
                },
                caller,
            )
            .await?;

        self.use_up(tenant, &hash, TokenPurpose::PasswordRecovery)
            .await?;

        let new = NewPassword {
            password,
            rules,
            own_names: &own_names,
        };
        self.credentials
            .set_password(tenant, user_id, new, false, caller)
            .await?;
        self.sessions
            .revoke_all_for_user(tenant, user_id, None, "password_reset", caller)
            .await?;

        // The person just proved they read a message sent to the address.
        let email = &found.snapshot().email;
        let proved = user.identifiers().iter().find(|identifier| {
            identifier.value.kind() == IdentifierKind::Email
                && identifier.value.normalized() == email
        });
        if let Some(identifier) = proved {
            if identifier.verified_at.is_none() {
                self.identity
                    .verify_identifier(tenant, user_id, identifier.id, caller)
                    .await?;
            }
            // A lockout their own forgetting caused must not keep them
            // out. The key is the one the identifier step counts by.
            let counted = format!("{}:{email}", IdentifierKind::Email.as_str());
            self.guard
                .succeeded(tenant, self.digest.sha256(counted.as_bytes()))
                .await?;
        }

        self.guard
            .succeeded(tenant, self.asking_key("recovery", email))
            .await?;

        let now = self.clock.now();
        let mut uow = self.units_of_work.begin(tenant).await?;
        let variables = [("tenant_name", settings.display_name.clone())];
        self.enqueue(
            uow.as_mut(),
            proved.map_or(email.as_str(), |identifier| identifier.value.display()),
            Template::PasswordChanged,
            locale_of(&[
                user.snapshot().profile.locale.as_deref(),
                Some(found.snapshot().locale.as_str()),
            ]),
            &variables,
            now + NOTICE_LIFETIME,
        )
        .await?;
        self.record(
            uow.as_mut(),
            caller,
            &AuthenticationEvent::PasswordReset { user_id },
        )?;
        uow.commit().await?;
        Ok(user_id)
    }

    /// Asks, for the signed-in person, to make `request.email` their
    /// address. A link goes to an address no other person has; a note with
    /// no link to one another person has. The answer is the same in both
    /// cases. The caller has checked that the sign-in is recent.
    ///
    /// # Errors
    ///
    /// Returns `RateLimited` if too much was asked about this address or
    /// from this address, `Invalid` with `identity.email_invalid` for a
    /// value that is not an address, and `Conflict` with
    /// `identity.identifier_duplicate` for the person's own address.
    pub async fn request_own_email_change(
        &self,
        tenant: &TenantContext,
        user: UserId,
        request: AccountRequest<'_>,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let settings = self.tenants.get(tenant).await?;
        let settings = settings.snapshot();
        self.admit(tenant, settings, "email_change", &request, caller)
            .await?;
        let (person, email) = self.email_change_of(tenant, user, request.email).await?;
        let locale = locale_of(&[person.snapshot().profile.locale.as_deref(), request.locale]);
        let taken = self
            .identity
            .find_by_login(tenant, email.normalized())
            .await?
            .is_some();

        let mut uow = self.units_of_work.begin(tenant).await?;
        if taken {
            let variables = [("tenant_name", settings.display_name.clone())];
            self.enqueue(
                uow.as_mut(),
                email.display(),
                Template::EmailInUse,
                locale,
                &variables,
                self.clock.now() + NOTICE_LIFETIME,
            )
            .await?;
        } else {
            self.send_link(
                uow.as_mut(),
                LinkFrom {
                    settings,
                    base: &self.request_base(tenant, settings),
                },
                TokenPurpose::EmailChange,
                &email,
                Some(user),
                locale,
            )
            .await?;
            self.record(
                uow.as_mut(),
                caller,
                &AuthenticationEvent::EmailChangeRequested { user_id: user },
            )?;
        }
        uow.commit().await
    }

    /// Asks, for an administrator, to make `email` a person's address: a
    /// link goes to it, and nothing changes until it is followed. Answers
    /// when the link stops working.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` with `identity.user_not_found`, `Invalid` with
    /// `identity.email_invalid` or `identity.workload_identifier_refused`,
    /// and `Conflict` with `identity.identifier_taken` when another person
    /// has the address, `identity.identifier_duplicate` when the person
    /// has it, and `identity.invalid_transition` for a deleted person.
    pub async fn request_email_change(
        &self,
        tenant: &TenantContext,
        user: UserId,
        email: &str,
        caller: Caller,
    ) -> Result<Timestamp, DomainError> {
        let (person, email) = self.email_change_of(tenant, user, email).await?;
        if self
            .identity
            .find_by_login(tenant, email.normalized())
            .await?
            .is_some()
        {
            return Err(DomainError::conflict(
                "identity.identifier_taken",
                "this login identifier is already in use",
            ));
        }
        let settings = self.tenants.get(tenant).await?;
        let settings = settings.snapshot();
        let locale = locale_of(&[person.snapshot().profile.locale.as_deref()]);
        // An administrator asked, not the person's browser: the link names
        // the tenant's host when it has one.
        let base = self.tenant_base(tenant, settings).await?;
        let mut uow = self.units_of_work.begin(tenant).await?;
        let expires_at = self
            .send_link(
                uow.as_mut(),
                LinkFrom {
                    settings,
                    base: &base,
                },
                TokenPurpose::EmailChange,
                &email,
                Some(user),
                locale,
            )
            .await?;
        self.record(
            uow.as_mut(),
            caller,
            &AuthenticationEvent::EmailChangeRequested { user_id: user },
        )?;
        uow.commit().await?;
        Ok(expires_at)
    }

    /// Finishes a change of address with the token the link carried: the
    /// new address becomes the person's verified primary address in place
    /// of the previous one, which is told. Answers the new address.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` with `authentication.verification_token_invalid`
    /// if the token is unknown, used, replaced or expired, if the person
    /// was removed, or if another person took the address meanwhile, in
    /// which case the token is spent.
    pub async fn confirm_email_change(
        &self,
        tenant: &TenantContext,
        token: &str,
        caller: Caller,
    ) -> Result<String, DomainError> {
        let hash = self.hash_of(token)?;
        let found = self
            .good_token(tenant, &hash, TokenPurpose::EmailChange)
            .await?;
        let user_id = found.snapshot().user_id.ok_or_else(invalid_token)?;
        // Whoever holds the link proved they read the new mailbox, for the
        // person the link was made for.
        let caller = Caller {
            actor: Actor::User(user_id),
            ..caller
        };
        let person = match self.identity.get(tenant, user_id).await {
            Ok(user)
                if user.kind() == UserKind::Human
                    && user.status() != hodor_identity::api::UserStatus::Deleted =>
            {
                user
            }
            Ok(_) => return Err(invalid_token()),
            Err(error) if error.kind() == ErrorKind::NotFound => return Err(invalid_token()),
            Err(error) => return Err(error),
        };
        let previous = person
            .primary_identifier(IdentifierKind::Email)
            .map(|identifier| identifier.value.display().to_owned());
        let email = found.snapshot().email.clone();
        let settings = self.tenants.get(tenant).await?;
        let settings = settings.snapshot();

        self.use_up(tenant, &hash, TokenPurpose::EmailChange)
            .await?;

        let mut uow = self.units_of_work.begin(tenant).await?;
        self.identity
            .replace_email_in(uow.as_mut(), user_id, &email, caller)
            .await
            .map_err(|error| match error.code() {
                "identity.identifier_taken" | "identity.identifier_duplicate" => invalid_token(),
                _ => error,
            })?;
        if let Some(previous) = previous {
            let variables = [("tenant_name", settings.display_name.clone())];
            self.enqueue(
                uow.as_mut(),
                &previous,
                Template::EmailChanged,
                locale_of(&[
                    person.snapshot().profile.locale.as_deref(),
                    Some(found.snapshot().locale.as_str()),
                ]),
                &variables,
                self.clock.now() + NOTICE_LIFETIME,
            )
            .await?;
        }
        self.record(
            uow.as_mut(),
            caller,
            &AuthenticationEvent::EmailChanged { user_id },
        )?;
        uow.commit().await?;
        Ok(email)
    }

    /// How many days the tenant waits before carrying out a deletion a
    /// person asks for now.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant cannot be read.
    pub async fn deletion_grace(&self, tenant: &TenantContext) -> Result<u32, DomainError> {
        Ok(self
            .tenants
            .get(tenant)
            .await?
            .snapshot()
            .settings
            .retention
            .account_deletion_grace_days)
    }

    /// Asks, for the signed-in person, for their account's deletion after
    /// the tenant's grace period, once they typed `delete`: every session
    /// and grant ends, and the person is told by email when it is due.
    /// Answers that moment. The caller has checked that the sign-in is
    /// recent. See `docs/architecture/contexts/identity.md`, "Deletion
    /// asked by the person".
    ///
    /// # Errors
    ///
    /// Returns `Invalid` with `identity.deletion_not_confirmed` unless
    /// `confirmation` is the word `delete`, and `Conflict` with
    /// `identity.invalid_transition` unless the person is active with no
    /// deletion due already.
    pub async fn request_deletion(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        confirmation: &str,
        caller: Caller,
    ) -> Result<Timestamp, DomainError> {
        if !confirmation.trim().eq_ignore_ascii_case("delete") {
            return Err(DomainError::invalid(
                "identity.deletion_not_confirmed",
                "type the word delete to ask for the account's deletion",
            ));
        }
        let found = self.tenants.get(tenant).await?;
        let settings = found.snapshot();
        let grace = Duration::days(i64::from(
            settings.settings.retention.account_deletion_grace_days,
        ));
        let mut uow = self.units_of_work.begin(tenant).await?;
        let person = self
            .identity
            .request_deletion_in(uow.as_mut(), user_id, grace, caller)
            .await?;
        let due_at = person.deletion_due_at().ok_or_else(|| {
            DomainError::internal(
                "identity.deletion_unknown",
                "a deletion asked for has no moment",
            )
        })?;
        if let Some(address) = person.primary_identifier(IdentifierKind::Email) {
            let variables = [
                ("tenant_name", settings.display_name.clone()),
                ("due_at", written(due_at)),
            ];
            self.enqueue(
                uow.as_mut(),
                address.value.display(),
                Template::AccountDeletionRequested,
                locale_of(&[person.snapshot().profile.locale.as_deref()]),
                &variables,
                due_at.max(self.clock.now() + NOTICE_LIFETIME),
            )
            .await?;
        }
        uow.commit().await?;
        Ok(due_at)
    }

    /// Changes the signed-in person's own password: the current one must
    /// be right, and is counted as a password at sign-in is. Every other
    /// session of the person ends, and the person is told.
    ///
    /// # Errors
    ///
    /// Returns `RateLimited` with `authentication.too_many_attempts` while
    /// a lockout is in force, `Unauthenticated` with
    /// `credential.current_password_wrong`, and what the credential
    /// context refuses of the new password.
    pub async fn change_own_password(
        &self,
        tenant: &TenantContext,
        change: OwnPasswordChange<'_>,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let person = self.identity.get(tenant, change.user).await?;
        let settings = self.tenants.get(tenant).await?;
        let settings = settings.snapshot();
        let key = self.counted_key(&person);
        self.guard
            .admit(
                tenant,
                &lockout_rules(settings),
                key,
                change.address,
                caller,
            )
            .await?;
        let own_names = own_names(&person);
        self.credentials
            .change_password(
                tenant,
                change.user,
                change.current,
                NewPassword {
                    password: change.new,
                    rules: password_rules(settings),
                    own_names: &own_names,
                },
                caller,
            )
            .await?;
        self.guard.succeeded(tenant, key).await?;
        self.sessions
            .revoke_all_for_user(
                tenant,
                change.user,
                Some(change.session),
                PASSWORD_CHANGED,
                caller,
            )
            .await?;
        self.tell_password_changed(tenant, settings, &person, caller, |user_id| {
            AuthenticationEvent::PasswordChanged { user_id }
        })
        .await
    }

    /// Gives a person a temporary password, for an administrator: checked
    /// as any new password is and marked temporary. Every session of the
    /// person ends, and the person is told.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` with `identity.user_not_found`, `Invalid` with
    /// `authentication.workload_password_refused` for a service account
    /// or an agent, `Conflict` with `identity.invalid_transition` for a
    /// deleted person, and what the credential context refuses.
    pub async fn give_temporary_password(
        &self,
        tenant: &TenantContext,
        user: UserId,
        password: &Secret<String>,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let person = self.identity.get(tenant, user).await?;
        if person.kind().is_workload() {
            return Err(DomainError::invalid(
                "authentication.workload_password_refused",
                "a service account or an agent has no password",
            ));
        }
        if person.status() == hodor_identity::api::UserStatus::Deleted {
            return Err(DomainError::conflict(
                "identity.invalid_transition",
                "a user that is deleted cannot be changed",
            ));
        }
        let settings = self.tenants.get(tenant).await?;
        let settings = settings.snapshot();
        let own_names = own_names(&person);
        self.credentials
            .set_password(
                tenant,
                user,
                NewPassword {
                    password,
                    rules: password_rules(settings),
                    own_names: &own_names,
                },
                true,
                caller,
            )
            .await?;
        self.sessions
            .revoke_all_for_user(tenant, user, None, PASSWORD_GIVEN, caller)
            .await?;
        self.tell_password_changed(tenant, settings, &person, caller, |user_id| {
            AuthenticationEvent::TemporaryPasswordGiven { user_id }
        })
        .await
    }

    /// Sets the password a person chose in place of a temporary one, at
    /// the end of a sign-in: by the tenant's policy, without the mark. The
    /// temporary password is the current one, so it is refused as reused.
    ///
    /// # Errors
    ///
    /// What the credential context refuses of the password.
    pub async fn replace_temporary_password(
        &self,
        tenant: &TenantContext,
        user: UserId,
        password: &Secret<String>,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let person = self.identity.get(tenant, user).await?;
        let settings = self.tenants.get(tenant).await?;
        let own_names = own_names(&person);
        self.credentials
            .set_password(
                tenant,
                user,
                NewPassword {
                    password,
                    rules: password_rules(settings.snapshot()),
                    own_names: &own_names,
                },
                false,
                caller,
            )
            .await
    }

    /// The person a change of address is for, and the address, checked.
    async fn email_change_of(
        &self,
        tenant: &TenantContext,
        user: UserId,
        typed: &str,
    ) -> Result<(User, NormalizedIdentifier), DomainError> {
        let email = NormalizedIdentifier::parse(IdentifierKind::Email, typed)?;
        let person = self.identity.get(tenant, user).await?;
        if person.kind().is_workload() {
            return Err(DomainError::invalid(
                "identity.workload_identifier_refused",
                "a service account or an agent has no login identifier",
            ));
        }
        if person.status() == hodor_identity::api::UserStatus::Deleted {
            return Err(DomainError::conflict(
                "identity.invalid_transition",
                "a user that is deleted cannot be changed",
            ));
        }
        if person.identifier_matching(&email).is_some() {
            return Err(DomainError::conflict(
                "identity.identifier_duplicate",
                "the user already has this login identifier",
            ));
        }
        Ok((person, email))
    }

    /// Tells a person, at their primary address if they have one, that
    /// their password changed, and records `event`.
    async fn tell_password_changed(
        &self,
        tenant: &TenantContext,
        settings: &TenantSnapshot,
        person: &User,
        caller: Caller,
        event: impl FnOnce(UserId) -> AuthenticationEvent + Send,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        if let Some(address) = person.primary_identifier(IdentifierKind::Email) {
            let variables = [("tenant_name", settings.display_name.clone())];
            self.enqueue(
                uow.as_mut(),
                address.value.display(),
                Template::PasswordChanged,
                locale_of(&[person.snapshot().profile.locale.as_deref()]),
                &variables,
                self.clock.now() + NOTICE_LIFETIME,
            )
            .await?;
        }
        self.record(uow.as_mut(), caller, &event(person.id()))?;
        uow.commit().await
    }

    /// What a person's attempts are counted by: the key the identifier
    /// step counts their own identifier by, as a step-up does.
    fn counted_key(&self, person: &User) -> [u8; 32] {
        let counted = person
            .primary_identifier(IdentifierKind::Email)
            .or_else(|| person.primary_identifier(IdentifierKind::Username))
            .map_or_else(
                || format!("user:{}", person.id()),
                |identifier| {
                    format!(
                        "{}:{}",
                        identifier.value.kind().as_str(),
                        identifier.value.normalized()
                    )
                },
            );
        self.digest.sha256(counted.as_bytes())
    }

    /// Counts one request against the address asked about and the address
    /// it came from. The counts are kept apart from those of sign-in and
    /// from each other by `scope`.
    async fn admit(
        &self,
        tenant: &TenantContext,
        settings: &TenantSnapshot,
        scope: &str,
        request: &AccountRequest<'_>,
        caller: Caller,
    ) -> Result<(), DomainError> {
        // Different spellings of one address share a count. Something that
        // is not an address is counted by what was typed.
        let key = NormalizedIdentifier::parse(IdentifierKind::Email, request.email).map_or_else(
            |_| {
                let counted = format!("{scope}:malformed:{}", request.email.trim().to_lowercase());
                self.digest.sha256(counted.as_bytes())
            },
            |email| self.asking_key(scope, email.normalized()),
        );
        self.guard
            .admit(
                tenant,
                &lockout_rules(settings),
                key,
                request.address,
                caller,
            )
            .await
    }

    /// What requests about a normalized address are counted by.
    fn asking_key(&self, scope: &str, email: &str) -> [u8; 32] {
        self.digest.sha256(format!("{scope}:{email}").as_bytes())
    }

    fn hash_of(&self, token: &str) -> Result<VerificationTokenHash, DomainError> {
        VerificationTokenHash::of_presented(token, self.digest.as_ref()).ok_or_else(invalid_token)
    }

    async fn good_token(
        &self,
        tenant: &TenantContext,
        hash: &VerificationTokenHash,
        purpose: TokenPurpose,
    ) -> Result<VerificationToken, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.tokens
            .find(uow.as_mut(), hash, purpose)
            .await?
            .filter(|token| token.is_good_at(self.clock.now()))
            .ok_or_else(invalid_token)
    }

    /// Only one request gets past this point for a token.
    async fn use_up(
        &self,
        tenant: &TenantContext,
        hash: &VerificationTokenHash,
        purpose: TokenPurpose,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let used = self
            .tokens
            .use_up(uow.as_mut(), hash, purpose, self.clock.now())
            .await?;
        uow.commit().await?;
        used.map(|_| ()).ok_or_else(invalid_token)
    }

    /// Makes a token, replacing earlier ones for the address, and queues
    /// the message that carries its link, all in the caller's unit of
    /// work.
    async fn send_link(
        &self,
        uow: &mut dyn UnitOfWork,
        from: LinkFrom<'_>,
        purpose: TokenPurpose,
        email: &NormalizedIdentifier,
        user_id: Option<UserId>,
        locale: Locale,
    ) -> Result<Timestamp, DomainError> {
        let now = self.clock.now();
        match (purpose, user_id) {
            // A person's newer request replaces their earlier link, whatever
            // address it went to.
            (TokenPurpose::EmailChange, Some(user)) => {
                self.tokens
                    .replace_earlier_of_user(uow, purpose, user, now)
                    .await?;
            }
            _ => {
                self.tokens
                    .replace_earlier(uow, purpose, email.normalized(), now)
                    .await?;
            }
        }
        let (token, secret) = VerificationToken::issue(
            purpose,
            email.normalized(),
            user_id,
            locale.as_str(),
            now,
            self.random.as_ref(),
            self.digest.as_ref(),
        );
        self.tokens.insert(uow, &token).await?;

        let (template, page) = match purpose {
            TokenPurpose::Registration => (Template::EmailVerification, "complete-registration"),
            TokenPurpose::PasswordRecovery => (Template::PasswordRecovery, "reset-password"),
            TokenPurpose::EmailChange => (Template::EmailChangeVerification, "confirm-email"),
        };
        let expires_at = token.snapshot().expires_at;
        let variables = [
            ("link", link(from.base, page, &secret)),
            ("tenant_name", from.settings.display_name.clone()),
            ("expires_at", written(expires_at)),
        ];
        self.enqueue(
            uow,
            email.display(),
            template,
            locale,
            &variables,
            expires_at,
        )
        .await?;
        Ok(expires_at)
    }

    /// Where a link starts for a person whose browser asked for it: the
    /// address the request reached.
    fn request_base(&self, tenant: &TenantContext, settings: &TenantSnapshot) -> String {
        address_of(
            &self.public_url,
            self.host_port,
            tenant,
            settings.slug.as_str(),
        )
    }

    /// Where a link starts in a message no browser asked for: the tenant's
    /// host when it has one, the installation's address otherwise.
    async fn tenant_base(
        &self,
        tenant: &TenantContext,
        settings: &TenantSnapshot,
    ) -> Result<String, DomainError> {
        if let Some(hosts) = &self.hosts
            && let Some(issuer) = hosts.get(tenant).await?.issuer
        {
            return Ok(issuer);
        }
        Ok(address_of(
            &self.public_url,
            self.host_port,
            &tenant.clone().at_host(None),
            settings.slug.as_str(),
        ))
    }

    async fn enqueue(
        &self,
        uow: &mut dyn UnitOfWork,
        recipient: &str,
        template: Template,
        locale: Locale,
        variables: &[(&str, String)],
        expires_at: Timestamp,
    ) -> Result<(), DomainError> {
        let variables: BTreeMap<String, String> = variables
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .collect();
        self.notifier
            .enqueue(
                uow,
                EnqueueMessage {
                    recipient: recipient.to_owned(),
                    template,
                    locale,
                    variables,
                    expires_at,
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

/// A person's login identifiers, which their password may not be.
fn own_names(person: &User) -> Vec<&str> {
    person
        .identifiers()
        .iter()
        .map(|identifier| identifier.value.normalized())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_moment_is_written_the_same_in_every_language() {
        let moment = Timestamp::UNIX_EPOCH + Duration::days(20_778) + Duration::minutes(845);
        assert_eq!(written(moment), "2026-11-21 14:05 UTC");
    }

    #[test]
    fn the_language_is_the_first_valid_preference_or_english() {
        assert_eq!(locale_of(&[None, Some("pt-BR")]).as_str(), "pt-BR");
        assert_eq!(locale_of(&[Some("not a tag"), Some("pt")]).as_str(), "pt");
        assert_eq!(locale_of(&[Some(" pt-BR ")]).as_str(), "pt-BR");
        assert_eq!(locale_of(&[None, None]).as_str(), "en");
        assert_eq!(locale_of(&[Some("")]).as_str(), "en");
    }
}
