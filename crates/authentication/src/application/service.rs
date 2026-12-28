//! The use cases of the authentication context: running a sign-in.

use crate::application::flows::FlowService;
use crate::application::ports::{
    RoutingQuestion, SignInCompletion, SignInRouting, TransactionStore,
};
use crate::application::routing::{Routing, own_address, own_ways_allowed};
use crate::domain::authenticator::{ExternalInput, StepInput};
use crate::domain::engine::{FlowEngine, Progress, Submitted, method_not_offered};
use crate::domain::enrollment::Enrolled;
use crate::domain::event::AuthenticationEvent;
use crate::domain::flow::AuthFlow;
use crate::domain::flow_version::Ended;
use crate::domain::transaction::{AuthTransaction, TransactionId, TransactionState};
use hodor_identity::api::{BreakGlassService, BreakGlassUse, IdentifierKind, IdentityService};
use hodor_kernel::{
    Actor, Caller, Clock, CorrelationId, Digest, DomainError, ErrorKind, EventEnvelope,
    EventMetadata, RandomSource, Secret, TenantContext, UnitOfWork, UnitOfWorkFactory, UserId,
};
use hodor_session::api::{
    Assurance, ClientInfo, Session, SessionId, SessionService, SessionTimeouts, SessionToken,
    StartSession,
};
use hodor_tenant::api::{SecondFactorPolicy, TenantService};
use std::sync::Arc;
use time::Duration;
use uuid::Uuid;

/// The key a sign-in waits for once every step is satisfied when its
/// password step proved a temporary password: the person chooses a new one
/// before the sign-in completes.
pub const NEW_PASSWORD: &str = "new_password";

/// Where a sign-in stands after an operation.
#[derive(Debug)]
pub enum SignIn {
    /// A step is waiting for input.
    Pending {
        /// Refers to the sign-in.
        transaction_id: TransactionId,
        /// The key of the step that is expected.
        step: String,
        /// The kinds the person may answer when the step is a choice, in
        /// the flow's order; empty otherwise.
        options: Vec<String>,
        /// The recovery codes made with a second factor the last step put
        /// in use, to be shown once; empty otherwise.
        recovery_codes: Vec<Secret<String>>,
    },
    /// The last input was rejected; the same step is expected again.
    Rejected {
        /// Refers to the sign-in.
        transaction_id: TransactionId,
        /// The key of the step that is expected.
        step: String,
        /// The kinds the person may answer when the step is a choice, in
        /// the flow's order; empty otherwise.
        options: Vec<String>,
        /// How many more rejections the sign-in tolerates.
        attempts_left: u32,
    },
    /// The sign-in has failed and a new one must be started.
    Failed,
    /// The sign-in completed and a session started.
    Completed {
        /// The session that started.
        session: Box<Session>,
        /// Its token, to be handed to the browser. Not available again.
        token: SessionToken,
        /// The recovery codes made with a second factor the last step put
        /// in use, to be shown once; empty otherwise.
        recovery_codes: Vec<Secret<String>>,
    },
}

/// A sign-in that was just started.
#[derive(Debug)]
pub struct StartedSignIn {
    /// Refers to the sign-in.
    pub transaction_id: TransactionId,
    /// The secret that every later operation on this sign-in must present.
    /// Given to the browser that started it and to nobody else; not
    /// available again.
    pub secret: Secret<String>,
    /// The key of the first step.
    pub step: String,
    /// The kinds the person may answer when the first step is a choice, in
    /// the flow's order; empty otherwise.
    pub options: Vec<String>,
}

/// What a step-up is asked to do: raise this session of this person,
/// carrying the methods that still count, to the assurance an application
/// asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepUpRequest {
    /// The session to raise.
    pub session_id: SessionId,
    /// Whose session it is.
    pub user_id: UserId,
    /// The methods of the session that still count.
    pub carried: Vec<String>,
    /// The assurance the application asked for, if it asked for one.
    pub demanded: Option<Assurance>,
}

/// What starting a step-up led to.
#[derive(Debug)]
pub enum StepUp {
    /// The step-up waits for its first step.
    Started(StartedSignIn),
    /// The person cannot reach what the step-up must reach with the
    /// factors they have; nothing was started.
    Unreachable,
    /// What is carried reaches it already; nothing was started.
    NotNeeded,
}

/// What a sign-in begun with a password just set led to, at the end of a
/// registration or a recovery.
#[derive(Debug)]
pub enum ProvenSignIn {
    /// Nothing more was asked: a session started.
    Completed {
        /// The session that started.
        session: Box<Session>,
        /// Its token, to be handed to the browser. Not available again.
        token: SessionToken,
    },
    /// A step remains, such as the second factor: the sign-in waits for it.
    Started(StartedSignIn),
    /// No sign-in could be started, or it could not complete: the person
    /// may not sign in, or what they proved does not reach what the
    /// tenant requires.
    Unreachable,
}

/// The use cases of the authentication context.
#[derive(Clone)]
pub struct AuthenticationService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    transactions: Arc<dyn TransactionStore>,
    engine: FlowEngine,
    flow: Arc<AuthFlow>,
    identity: IdentityService,
    sessions: SessionService,
    tenants: TenantService,
    digest: Arc<dyn Digest>,
    random: Arc<dyn RandomSource>,
    clock: Arc<dyn Clock>,
    break_glass: Option<BreakGlassService>,
    routing: Routing,
    completion: Option<Arc<dyn SignInCompletion>>,
    flows: Option<FlowService>,
}

impl std::fmt::Debug for AuthenticationService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticationService")
            .field("flow", &self.flow.name)
            .finish_non_exhaustive()
    }
}

/// The person's primary login identifier as the identifier step counts
/// what is typed, so that a sign-in started for them shares the counts of
/// their own identifier.
fn counted_identifier(user: &hodor_identity::api::User) -> String {
    user.primary_identifier(IdentifierKind::Email)
        .or_else(|| user.primary_identifier(IdentifierKind::Username))
        .map_or_else(
            || format!("user:{}", user.id()),
            |identifier| {
                format!(
                    "{}:{}",
                    identifier.value.kind().as_str(),
                    identifier.value.normalized()
                )
            },
        )
}

/// Where a sign-in comes from, as [`AuthenticationService::origin`]
/// answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInOrigin {
    /// The application the sign-in is made for, if any.
    pub application: Option<uuid::Uuid>,
    /// The address the sign-in started from, if known.
    pub client_address: Option<String>,
}

fn not_found() -> DomainError {
    DomainError::not_found(
        "authentication.transaction_not_found",
        "this sign-in does not exist; start again",
    )
}

impl AuthenticationService {
    /// Wires the use cases to their ports and to the contexts they ask.
    ///
    /// # Errors
    ///
    /// Returns an `Invalid` error if the flow is not valid for the engine.
    /// An invalid flow is never run.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        transactions: Arc<dyn TransactionStore>,
        engine: FlowEngine,
        flow: AuthFlow,
        identity: IdentityService,
        sessions: SessionService,
        tenants: TenantService,
        digest: Arc<dyn Digest>,
        random: Arc<dyn RandomSource>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, DomainError> {
        engine.validate(&flow)?;
        Ok(Self {
            units_of_work,
            transactions,
            engine,
            flow: Arc::new(flow),
            identity,
            sessions,
            tenants,
            digest,
            random,
            clock,
            break_glass: None,
            routing: None,
            completion: None,
            flows: None,
        })
    }

    /// Records each sign-in and step-up of a break-glass account through
    /// `break_glass`, and fails the sign-in when the use cannot be
    /// recorded. Without it, nothing is recorded.
    #[must_use]
    pub fn with_break_glass(mut self, break_glass: BreakGlassService) -> Self {
        self.break_glass = Some(break_glass);
        self
    }

    /// Holds every way in to the tenant's routing rules: the identifier
    /// step asks the route of what was typed, and a sign-in at the end of a
    /// registration or a recovery the route of the person's address.
    /// Without it, nothing is routed. See
    /// `docs/architecture/contexts/federation.md`, "How the server holds
    /// the route".
    #[must_use]
    pub fn with_routing(mut self, routing: Arc<dyn SignInRouting>) -> Self {
        self.routing = Some(routing);
        self
    }

    /// Tells `completion` of every sign-in that completes, before its
    /// session starts, as the federation context needs to make a link that
    /// waited for it. Without it, nobody is told.
    #[must_use]
    pub fn with_completion(mut self, completion: Arc<dyn SignInCompletion>) -> Self {
        self.completion = Some(completion);
        self
    }

    /// Runs each sign-in on the flow its tenant has in force, as `flows`
    /// keeps it, and records what the version in report-only would have
    /// asked. Without it, every sign-in runs on the flow given to
    /// [`AuthenticationService::new`].
    #[must_use]
    pub fn with_flows(mut self, flows: FlowService) -> Self {
        self.flows = Some(flows);
        self
    }

    /// The use cases of the tenants' flows this service runs sign-ins
    /// on, when it was given them.
    #[must_use]
    pub const fn flows(&self) -> Option<&FlowService> {
        self.flows.as_ref()
    }

    /// The flow a sign-in of the tenant starts on now.
    async fn flow_now(&self, tenant: &TenantContext) -> Result<Arc<AuthFlow>, DomainError> {
        match &self.flows {
            Some(flows) => flows.in_force(tenant).await,
            None => Ok(self.flow.clone()),
        }
    }

    /// The flow a sign-in started on, which it keeps to its end, whatever
    /// is published meanwhile.
    async fn flow_of(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
    ) -> Result<Arc<AuthFlow>, DomainError> {
        let state = transaction.snapshot();
        match &self.flows {
            Some(flows) => {
                flows
                    .flow_named(tenant, &state.flow_name, state.flow_version)
                    .await
            }
            None => Ok(self.flow.clone()),
        }
    }

    /// Starts a sign-in. Returns its identifier, the secret that binds it
    /// to whoever started it, and the first step.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn start(
        &self,
        tenant: &TenantContext,
        client: ClientInfo,
    ) -> Result<StartedSignIn, DomainError> {
        self.start_for(tenant, client, None).await
    }

    /// Starts a sign-in made for `application`, the application of the
    /// client whose pending authorization request the browser holds, read
    /// on the server; `None` for a sign-in started without one, as on the
    /// account page. The routing rules of that application are tried for
    /// it before the tenant's.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn start_for(
        &self,
        tenant: &TenantContext,
        client: ClientInfo,
        application: Option<Uuid>,
    ) -> Result<StartedSignIn, DomainError> {
        let mut bytes = [0_u8; 32];
        self.random.fill(&mut bytes);
        let secret: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let binding = self.digest.sha256(secret.as_bytes());

        let flow = self.flow_now(tenant).await?;
        let transaction = AuthTransaction::start(&flow, client, binding, self.clock.now())
            .for_application(application);
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.transactions.insert(uow.as_mut(), &transaction).await?;
        uow.commit().await?;
        let (step, options) = self.waiting(tenant, &flow, &transaction).await?;
        Ok(StartedSignIn {
            transaction_id: transaction.id(),
            secret: Secret::from(secret),
            step,
            options,
        })
    }

    /// Starts a step-up of a session, as
    /// `docs/architecture/contexts/authentication.md`, "Step-up", says.
    ///
    /// # Errors
    ///
    /// Returns an error if storage or an authenticator fails.
    pub async fn start_step_up(
        &self,
        tenant: &TenantContext,
        client: ClientInfo,
        request: StepUpRequest,
    ) -> Result<StepUp, DomainError> {
        let user = match self.identity.get(tenant, request.user_id).await {
            Ok(user) if user.may_sign_in() => user,
            Ok(_) => return Ok(StepUp::Unreachable),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(StepUp::Unreachable),
            Err(error) => return Err(error),
        };
        // Counted as the identifier step counts what is typed, so that a
        // step-up shares the counts of the person's own identifier.
        let counted = counted_identifier(&user);
        let mut bytes = [0_u8; 32];
        self.random.fill(&mut bytes);
        let secret: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let binding = self.digest.sha256(secret.as_bytes());
        let flow = self.flow_now(tenant).await?;
        let satisfied = self.engine.satisfied_by(&flow, &request.carried);
        let mut transaction = AuthTransaction::start_step_up(
            &flow,
            client,
            binding,
            self.clock.now(),
            request.session_id,
            request.user_id,
            self.digest.sha256(counted.as_bytes()),
            request.carried,
            satisfied,
            request.demanded,
        );
        let demanded = self.demanded(tenant, &transaction).await?;
        let must_reach = flow.minimum_assurance.max(demanded);
        if !self
            .engine
            .reachable(tenant, &flow, &transaction, must_reach)
            .await?
        {
            return Ok(StepUp::Unreachable);
        }
        self.engine
            .settle(tenant, &flow, &mut transaction, demanded)
            .await?;
        if transaction.all_steps_satisfied(&flow) {
            return Ok(StepUp::NotNeeded);
        }
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.transactions.insert(uow.as_mut(), &transaction).await?;
        uow.commit().await?;
        let (step, options) = self.waiting(tenant, &flow, &transaction).await?;
        Ok(StepUp::Started(StartedSignIn {
            transaction_id: transaction.id(),
            secret: Secret::from(secret),
            step,
            options,
        }))
    }

    /// Starts a sign-in for `user_id` with `proven`, the methods the
    /// person just proved outside a sign-in, such as the password set at
    /// the end of a registration or a recovery: the steps they satisfy are
    /// passed over, and every later step of the flow is asked as at any
    /// sign-in, its attempts counted with those of the person's own
    /// identifier. Completes at once when nothing more is asked. See
    /// `docs/architecture/contexts/authentication.md`, "Signed in at the
    /// end".
    ///
    /// # Errors
    ///
    /// Returns an error if storage or an authenticator fails.
    pub async fn start_proven(
        &self,
        tenant: &TenantContext,
        client: ClientInfo,
        user_id: UserId,
        proven: Vec<String>,
    ) -> Result<ProvenSignIn, DomainError> {
        let user = match self.identity.get(tenant, user_id).await {
            Ok(user) if user.may_sign_in() => user,
            Ok(_) => return Ok(ProvenSignIn::Unreachable),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(ProvenSignIn::Unreachable);
            }
            Err(error) => return Err(error),
        };
        // A person whose route does not allow Hodor's own ways is not
        // signed in with the password just set; a registration or a
        // recovery has no application.
        let address = own_address(&user);
        let question = RoutingQuestion {
            address: address.as_deref(),
            application: None,
            client_address: client.address.as_deref(),
        };
        if !own_ways_allowed(&self.routing, tenant, question).await? {
            return Ok(ProvenSignIn::Unreachable);
        }
        let counted = counted_identifier(&user);
        let mut bytes = [0_u8; 32];
        self.random.fill(&mut bytes);
        let secret: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let binding = self.digest.sha256(secret.as_bytes());
        let flow = self.flow_now(tenant).await?;
        let satisfied = self.engine.satisfied_by(&flow, &proven);
        let mut transaction = AuthTransaction::start_proven(
            &flow,
            client,
            binding,
            self.clock.now(),
            user_id,
            self.digest.sha256(counted.as_bytes()),
            proven,
            satisfied,
        );
        // The later steps are asked as at any sign-in, whether or not the
        // person has the means for them: one who cannot give them fails as
        // any sign-in does.
        let demanded = self.demanded(tenant, &transaction).await?;
        self.engine
            .settle(tenant, &flow, &mut transaction, demanded)
            .await?;
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.transactions.insert(uow.as_mut(), &transaction).await?;
        uow.commit().await?;
        if !transaction.all_steps_satisfied(&flow) {
            let (step, options) = self.waiting(tenant, &flow, &transaction).await?;
            return Ok(ProvenSignIn::Started(StartedSignIn {
                transaction_id: transaction.id(),
                secret: Secret::from(secret),
                step,
                options,
            }));
        }
        match self
            .complete(tenant, &flow, transaction, "password")
            .await?
        {
            SignIn::Completed { session, token, .. } => {
                Ok(ProvenSignIn::Completed { session, token })
            }
            _ => Ok(ProvenSignIn::Unreachable),
        }
    }

    /// The assurance a list of methods amounts to, or `None` when none of
    /// them proves anything: the one table of methods and factors, for
    /// the other contexts.
    #[must_use]
    pub fn assurance_of(&self, methods: &[String]) -> Option<Assurance> {
        self.engine.assurance_of_methods(methods)
    }

    /// The alternatives a sign-in of the tenant may take at its start, in
    /// the order of the flow, for the pages to offer.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant's settings cannot be read.
    pub async fn alternatives(&self, tenant: &TenantContext) -> Result<Vec<String>, DomainError> {
        let flow = self.flow_now(tenant).await?;
        self.engine.offered_alternatives(tenant, &flow).await
    }

    /// Says which step a sign-in is waiting for, so that its page can be
    /// shown again.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if there is no such sign-in, and `Conflict` if it
    /// is no longer in progress.
    pub async fn describe(
        &self,
        tenant: &TenantContext,
        id: TransactionId,
        secret: &str,
    ) -> Result<SignIn, DomainError> {
        let transaction = self.load(tenant, id, secret).await?;
        transaction.require_in_progress(self.clock.now())?;
        let flow = self.flow_of(tenant, &transaction).await?;
        self.pending(tenant, &flow, &transaction).await
    }

    /// Where a sign-in in progress comes from: the application it is made
    /// for and the address it started from, which its route is asked with.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if there is no such sign-in, and `Conflict` if it
    /// is no longer in progress.
    pub async fn origin(
        &self,
        tenant: &TenantContext,
        id: TransactionId,
        secret: &str,
    ) -> Result<SignInOrigin, DomainError> {
        let transaction = self.load(tenant, id, secret).await?;
        transaction.require_in_progress(self.clock.now())?;
        Ok(SignInOrigin {
            application: transaction.application(),
            client_address: transaction.snapshot().client.address.clone(),
        })
    }

    /// Asks the current step of a sign-in, or an alternative while no step
    /// has been satisfied, for a challenge, with what the person gave in
    /// `asked`, and returns what the browser needs to answer it. For the
    /// email alternatives this sends the code or the link.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if there is no such sign-in, `Conflict` if it is
    /// not in progress or was advanced by another request meanwhile,
    /// `Invalid` if the step is not the current step or needs no challenge,
    /// `Forbidden` for an alternative the tenant does not offer, and
    /// `RateLimited` when too much was asked.
    pub async fn challenge(
        &self,
        tenant: &TenantContext,
        id: TransactionId,
        secret: &str,
        asked: ExternalInput,
    ) -> Result<serde_json::Value, DomainError> {
        let loaded = self.load(tenant, id, secret).await?;
        let mut transaction = loaded.clone();
        let flow = self.flow_of(tenant, &transaction).await?;
        let demanded = self.demanded(tenant, &transaction).await?;
        let options = self
            .engine
            .challenge(
                tenant,
                &flow,
                &mut transaction,
                &asked,
                demanded,
                self.clock.now(),
            )
            .await?;
        // An authenticator that keeps nothing in the sign-in, as the email
        // alternatives do, leaves it as it was loaded: it is not stored
        // again. Storing it would refuse this request whenever another one
        // stored the sign-in meanwhile, such as the page's own request for
        // the passkey challenge, after the code or the link was sent.
        if transaction != loaded {
            self.store(tenant, &transaction, None).await?;
        }
        Ok(options)
    }

    /// Runs the current step of a sign-in with what was submitted.
    ///
    /// The step's authenticator runs with no database transaction open.
    /// The result is then stored against the version that was read; if
    /// another request advanced the sign-in meanwhile, this one is refused.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if there is no such sign-in, `Conflict` if it is
    /// not in progress or was advanced by another request, `Invalid` if
    /// the input is for another step, `RateLimited` when attempts are
    /// being limited, and `Unavailable` when a dependency is.
    pub async fn submit(
        &self,
        tenant: &TenantContext,
        id: TransactionId,
        secret: &str,
        input: StepInput,
    ) -> Result<SignIn, DomainError> {
        let mut transaction = self.load(tenant, id, secret).await?;
        let now = self.clock.now();
        let step = input.step_key().to_owned();
        let step = step.as_str();
        let flow = self.flow_of(tenant, &transaction).await?;
        self.hold_identifier_to_route(tenant, &flow, &transaction, &input, now)
            .await?;
        let demanded = self.demanded(tenant, &transaction).await?;
        let Submitted { progress, enrolled } = self
            .engine
            .submit_step(tenant, &flow, &mut transaction, &input, demanded, now)
            .await?;
        // The factor is in use already, whatever becomes of the sign-in.
        let recovery_codes = match enrolled {
            Some(enrolled) => self.enrolled(tenant, &transaction, enrolled).await?,
            None => Vec::new(),
        };

        match progress {
            Progress::Next { .. } => {
                self.store(tenant, &transaction, None).await?;
                let mut pending = self.pending(tenant, &flow, &transaction).await?;
                if let SignIn::Pending {
                    recovery_codes: shown,
                    ..
                } = &mut pending
                {
                    *shown = recovery_codes;
                }
                Ok(pending)
            }
            Progress::Rejected { attempts_left } => {
                self.store(tenant, &transaction, Some(self.failed(step, &transaction)))
                    .await?;
                // The step the sign-in is waiting for, which is not the
                // one that was tried when an alternative was rejected.
                let (step, options) = self.waiting(tenant, &flow, &transaction).await?;
                Ok(SignIn::Rejected {
                    transaction_id: transaction.id(),
                    step,
                    options,
                    attempts_left,
                })
            }
            Progress::Failed => {
                self.store(tenant, &transaction, Some(self.failed(step, &transaction)))
                    .await?;
                Ok(SignIn::Failed)
            }
            // A temporary password was proved: the person chooses a new one
            // before the sign-in completes.
            Progress::ReadyToComplete if transaction.awaits_new_password(&flow) => {
                self.store(tenant, &transaction, None).await?;
                Ok(SignIn::Pending {
                    transaction_id: transaction.id(),
                    step: NEW_PASSWORD.to_owned(),
                    options: Vec::new(),
                    recovery_codes,
                })
            }
            Progress::ReadyToComplete => {
                match self.complete(tenant, &flow, transaction, step).await? {
                    SignIn::Completed { session, token, .. } => Ok(SignIn::Completed {
                        session,
                        token,
                        recovery_codes,
                    }),
                    other => Ok(other),
                }
            }
        }
    }

    /// Refuses the identifier the sign-in waits for when the route of what
    /// was typed does not allow Hodor's own ways, before the engine runs:
    /// the sign-in does not move. Every identifier of one domain is
    /// refused alike, whether or not anyone has it.
    async fn hold_identifier_to_route(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        transaction: &AuthTransaction,
        input: &StepInput,
        now: hodor_kernel::Timestamp,
    ) -> Result<(), DomainError> {
        let StepInput::Identifier(typed) = input else {
            return Ok(());
        };
        if self.routing.is_none()
            || transaction.state_at(now) != TransactionState::InProgress
            || Self::pending_step(flow, transaction).ok().as_deref() != Some(input.step_key())
        {
            return Ok(());
        }
        let question = RoutingQuestion {
            address: Some(typed.as_str()),
            application: transaction.application(),
            client_address: transaction.snapshot().client.address.as_deref(),
        };
        if own_ways_allowed(&self.routing, tenant, question).await? {
            Ok(())
        } else {
            Err(method_not_offered())
        }
    }

    /// The person a sign-in waiting for [`NEW_PASSWORD`] is for, so that
    /// their new password can be set before the sign-in completes with
    /// [`AuthenticationService::complete_with_new_password`].
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if there is no such sign-in, `Conflict` if it is
    /// not in progress, and `Invalid` with `authentication.unexpected_step`
    /// if it is not waiting for a new password.
    pub async fn awaiting_new_password(
        &self,
        tenant: &TenantContext,
        id: TransactionId,
        secret: &str,
    ) -> Result<UserId, DomainError> {
        let transaction = self.load(tenant, id, secret).await?;
        let flow = self.flow_of(tenant, &transaction).await?;
        self.waiting_for_new_password(&flow, &transaction)
    }

    /// Completes a sign-in that waited for [`NEW_PASSWORD`], once the
    /// person's new password is set: as any sign-in completes, the person
    /// loaded again and the assurance checked.
    ///
    /// # Errors
    ///
    /// As [`AuthenticationService::awaiting_new_password`], and `Conflict`
    /// if another request advanced the sign-in meanwhile.
    pub async fn complete_with_new_password(
        &self,
        tenant: &TenantContext,
        id: TransactionId,
        secret: &str,
    ) -> Result<SignIn, DomainError> {
        let mut transaction = self.load(tenant, id, secret).await?;
        let flow = self.flow_of(tenant, &transaction).await?;
        let user_id = self.waiting_for_new_password(&flow, &transaction)?;
        transaction.record_new_password_chosen();
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.record(
            uow.as_mut(),
            &AuthenticationEvent::TemporaryPasswordReplaced { user_id },
        )?;
        uow.commit().await?;
        self.complete(tenant, &flow, transaction, NEW_PASSWORD)
            .await
    }

    fn waiting_for_new_password(
        &self,
        flow: &AuthFlow,
        transaction: &AuthTransaction,
    ) -> Result<UserId, DomainError> {
        transaction.require_in_progress(self.clock.now())?;
        match transaction.candidate() {
            Some(user_id) if transaction.awaits_new_password(flow) => Ok(user_id),
            _ => Err(DomainError::invalid(
                "authentication.unexpected_step",
                format!(
                    "this sign-in is waiting for the `{}` step",
                    Self::pending_step(flow, transaction)?
                ),
            )),
        }
    }

    /// Records that the enrollment step put a factor in use, and answers
    /// the recovery codes made with it.
    async fn enrolled(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
        enrolled: Enrolled,
    ) -> Result<Vec<Secret<String>>, DomainError> {
        if let Some(user_id) = transaction.candidate() {
            let mut uow = self.units_of_work.begin(tenant).await?;
            let event = AuthenticationEvent::SecondFactorEnrolled {
                user_id,
                kind: enrolled.kind.as_str(),
            };
            self.record(uow.as_mut(), &event)?;
            uow.commit().await?;
        }
        Ok(enrolled.recovery_codes)
    }

    /// Ends a sign-in. Ending one that has already ended changes nothing.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if there is no such sign-in.
    pub async fn cancel(
        &self,
        tenant: &TenantContext,
        id: TransactionId,
        secret: &str,
    ) -> Result<(), DomainError> {
        let mut transaction = self.load(tenant, id, secret).await?;
        if transaction.state_at(self.clock.now()) == TransactionState::InProgress {
            transaction.cancel();
            self.store(tenant, &transaction, None).await?;
        }
        Ok(())
    }

    /// Completes a sign-in whose last step was just satisfied.
    async fn complete(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        transaction: AuthTransaction,
        last_step: &str,
    ) -> Result<SignIn, DomainError> {
        let demanded = self.demanded(tenant, &transaction).await?;
        let (outcome, transaction) = self
            .complete_on(tenant, flow, transaction, last_step, demanded)
            .await?;
        // Once the sign-in's answer is decided and its own units of work
        // committed: what the version in report-only would have asked.
        if let Some(flows) = &self.flows {
            let ended = match &outcome {
                SignIn::Completed { .. } => Some(Ended::Completed),
                SignIn::Failed => Some(Ended::Failed),
                _ => None,
            };
            if let Some(ended) = ended {
                flows
                    .record_sign_in(tenant, &transaction, demanded, ended)
                    .await;
            }
        }
        Ok(outcome)
    }

    /// Completes a sign-in, answering how it ended and the sign-in as it
    /// was last stored.
    async fn complete_on(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        mut transaction: AuthTransaction,
        last_step: &str,
        demanded: Assurance,
    ) -> Result<(SignIn, AuthTransaction), DomainError> {
        let now = self.clock.now();
        // The last check, made at the moment of completion: the user must
        // be allowed to sign in now, whatever was true at earlier steps.
        let allowed = match transaction.candidate() {
            Some(user_id) => self.may_sign_in(tenant, user_id).await?,
            None => false,
        };
        // What the sign-in must reach is read again: the tenant's policy
        // as it is now, whatever it was at earlier steps.
        let must_reach = flow.minimum_assurance.max(demanded);
        let assurance = self
            .engine
            .assurance(&transaction)
            .filter(|reached| *reached >= must_reach);
        // Losing trust while another proof was pending invalidates any
        // earlier decision made with the trusted browser condition.
        let allowed = if allowed
            && transaction
                .snapshot()
                .signals
                .is_some_and(|s| s.trusted_device)
        {
            if let Some(user) = transaction.candidate() {
                self.sessions.device_signals(tenant, user).await?.1
            } else {
                false
            }
        } else {
            allowed
        };
        let (Some(assurance), true) = (assurance, allowed) else {
            transaction.cancel();
            self.store(
                tenant,
                &transaction,
                Some(self.failed(last_step, &transaction)),
            )
            .await?;
            return Ok((SignIn::Failed, transaction));
        };

        // Marking the transaction completed is guarded by its version, so
        // only one request gets past this point.
        let user_id = transaction.complete(flow, now)?;
        self.store(tenant, &transaction, None).await?;

        let methods = transaction.snapshot().satisfied_methods.clone();
        // A link that waited for this sign-in is made now, once the person
        // proved the account it is for, before the session starts.
        if let Some(completion) = &self.completion {
            completion
                .completed(tenant, transaction.id(), user_id, &methods)
                .await?;
        }
        let started = match transaction.snapshot().raised_session {
            // A step-up raises its session, only while it is still active
            // and still the person's.
            Some(session_id) => match self
                .sessions
                .raise(
                    tenant,
                    user_id,
                    session_id,
                    &methods,
                    assurance,
                    Caller::system(),
                )
                .await
            {
                Ok(raised) => raised,
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return Ok((SignIn::Failed, transaction));
                }
                Err(error) => return Err(error),
            },
            None => {
                self.start_session(tenant, &transaction, user_id, assurance, methods.clone())
                    .await?
            }
        };
        let (session, token) = started;

        // The use of a break-glass account is never silent: if it cannot
        // be recorded, the token is never returned.
        if let Some(break_glass) = &self.break_glass {
            let how = if transaction.snapshot().raised_session.is_some() {
                BreakGlassUse::StepUp
            } else {
                BreakGlassUse::SignIn
            };
            break_glass
                .record_use(
                    tenant,
                    user_id,
                    how,
                    Some(session.id().to_string()),
                    Caller::system(),
                )
                .await?;
        }

        let mut uow = self.units_of_work.begin(tenant).await?;
        // A sign-in of the person keeps an account whose deletion they
        // asked for: see `docs/architecture/contexts/identity.md`,
        // "Deletion asked by the person".
        self.identity
            .cancel_deletion_in(
                uow.as_mut(),
                user_id,
                Caller {
                    actor: Actor::User(user_id),
                    correlation_id: CorrelationId::generate(),
                },
            )
            .await?;
        let event = AuthenticationEvent::Succeeded {
            signals: transaction.snapshot().signals,
            user_id,
            session_id: session.id().to_string(),
            methods,
        };
        self.record(uow.as_mut(), &event)?;
        uow.commit().await?;
        Ok((
            SignIn::Completed {
                session: Box::new(session),
                token,
                recovery_codes: Vec::new(),
            },
            transaction,
        ))
    }

    async fn start_session(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
        user_id: UserId,
        assurance: Assurance,
        methods: Vec<String>,
    ) -> Result<(Session, SessionToken), DomainError> {
        use hodor_session::api::SessionLimit;
        use hodor_tenant::api::WhenReached;
        let found = self.tenants.get(tenant).await?;
        let settings = &found.snapshot().settings;
        let policy = &settings.session;
        let limit = match (
            settings.session_limit.maximum,
            settings.session_limit.when_reached,
        ) {
            (None, _) => SessionLimit::Unlimited,
            (Some(n), WhenReached::EndOldest) => SessionLimit::EndOldest(n),
            (Some(n), WhenReached::RefuseNew) => {
                // Emergency access must remain possible at the limit.
                let emergency = if let Some(service) = &self.break_glass {
                    match service.get(tenant, user_id).await {
                        Ok(_) => true,
                        Err(e) if e.code() == "identity.break_glass_account_not_found" => false,
                        Err(e) => return Err(e),
                    }
                } else {
                    false
                };
                if emergency {
                    SessionLimit::EndOldest(n)
                } else {
                    SessionLimit::RefuseNew(n)
                }
            }
        };
        let command = StartSession {
            user_id,
            assurance,
            methods,
            timeouts: SessionTimeouts {
                idle: Duration::seconds(i64::from(policy.idle_timeout_seconds)),
                absolute: Duration::seconds(i64::from(policy.absolute_timeout_seconds)),
            },
            client: transaction.snapshot().client.clone(),
        };
        self.sessions
            .start_limited(tenant, command, Caller::system(), limit)
            .await
    }

    /// The assurance a sign-in must reach beyond the flow's own minimum:
    /// the tenant's policy, raised by what an application asked of a
    /// step-up.
    async fn demanded(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
    ) -> Result<Assurance, DomainError> {
        let policy = self
            .tenants
            .get(tenant)
            .await?
            .snapshot()
            .settings
            .authentication
            .second_factor;
        let by_policy = match policy {
            SecondFactorPolicy::NotRequired => Assurance::SingleFactor,
            SecondFactorPolicy::Required => Assurance::MultiFactor,
        };
        Ok(transaction
            .snapshot()
            .demanded
            .map_or(by_policy, |asked| asked.max(by_policy)))
    }

    async fn may_sign_in(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
    ) -> Result<bool, DomainError> {
        match self.identity.get(tenant, user_id).await {
            Ok(user) => Ok(user.may_sign_in()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Loads a sign-in for whoever presents its secret. A wrong secret is
    /// answered exactly like a sign-in that does not exist.
    async fn load(
        &self,
        tenant: &TenantContext,
        id: TransactionId,
        secret: &str,
    ) -> Result<AuthTransaction, DomainError> {
        let presented = self.digest.sha256(secret.as_bytes());
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.transactions
            .get(uow.as_mut(), id)
            .await?
            .filter(|transaction| transaction.is_bound_to(&presented))
            .ok_or_else(not_found)
    }

    async fn store(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
        event: Option<AuthenticationEvent>,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.transactions.update(uow.as_mut(), transaction).await?;
        if let Some(event) = event {
            self.record(uow.as_mut(), &event)?;
        }
        uow.commit().await
    }

    fn pending_step(flow: &AuthFlow, transaction: &AuthTransaction) -> Result<String, DomainError> {
        if transaction.awaits_new_password(flow) {
            return Ok(NEW_PASSWORD.to_owned());
        }
        flow.steps
            .get(transaction.snapshot().current_step)
            .map(|step| step.key.clone())
            .ok_or_else(|| {
                DomainError::conflict(
                    "authentication.no_step_pending",
                    "every step of this sign-in is already satisfied",
                )
            })
    }

    /// The step a sign-in waits for, and when it is a choice the kinds the
    /// person may answer.
    async fn waiting(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        transaction: &AuthTransaction,
    ) -> Result<(String, Vec<String>), DomainError> {
        let step = Self::pending_step(flow, transaction)?;
        let is_choice = flow
            .steps
            .get(transaction.snapshot().current_step)
            .is_some_and(|current| current.key == step && current.is_choice());
        if !is_choice {
            return Ok((step, Vec::new()));
        }
        let must_reach = flow
            .minimum_assurance
            .max(self.demanded(tenant, transaction).await?);
        let options = self
            .engine
            .options_offered(tenant, flow, transaction, must_reach)
            .await?;
        Ok((step, options))
    }

    async fn pending(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        transaction: &AuthTransaction,
    ) -> Result<SignIn, DomainError> {
        let (step, options) = self.waiting(tenant, flow, transaction).await?;
        Ok(SignIn::Pending {
            transaction_id: transaction.id(),
            step,
            options,
            recovery_codes: Vec::new(),
        })
    }

    #[allow(clippy::unused_self)]
    fn failed(&self, step: &str, transaction: &AuthTransaction) -> AuthenticationEvent {
        AuthenticationEvent::Failed {
            step: step.to_owned(),
            user_id: transaction.candidate(),
        }
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        event: &AuthenticationEvent,
    ) -> Result<(), DomainError> {
        let caller = Caller::system();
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
