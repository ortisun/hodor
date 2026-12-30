//! The engine that interprets flows.

use crate::domain::authenticator::{Authenticator, ExternalInput, Factor, StepInput, StepOutcome};
use crate::domain::enrollment::Enrolled;
use crate::domain::flow::{AuthFlow, Condition, FlowStep, Requirement};
use crate::domain::flow_check::{
    self, Availability, Catalog, CatalogKind, KNOWN_KINDS, KindTraits, Problem,
};
use crate::domain::transaction::{AuthTransaction, TransactionStatus};
use hodor_kernel::{DomainError, TenantContext, Timestamp, UserId};
use hodor_session::api::Assurance;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

/// What submitting a step led to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// The step was satisfied; this step comes next.
    Next {
        /// The key of the next step.
        step: String,
    },
    /// The step was satisfied and it was the last one. The transaction can
    /// be completed.
    ReadyToComplete,
    /// The step was rejected. The same step is expected again.
    Rejected {
        /// How many more rejections the transaction tolerates.
        attempts_left: u32,
    },
    /// The step was rejected once too often. The transaction has failed.
    Failed,
}

/// What submitting a step led to, and what the step put in use, if it was
/// the enrollment step: the recovery codes made with it are to be shown
/// once.
#[derive(Debug, Clone)]
pub struct Submitted {
    /// Where the transaction stands.
    pub progress: Progress,
    /// What the step enrolled, when it enrolled something.
    pub enrolled: Option<Enrolled>,
}

/// The groups a person is in, directly or through a group inside it, for
/// the conditions on groups. Answered by the identity context.
#[async_trait::async_trait]
pub trait GroupMemberships: Send + Sync {
    /// Every group the person is in.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn groups_of(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<BTreeSet<Uuid>, DomainError>;
}

/// Whether a person has the means for a kind of authenticator, at a point
/// of a sign-in: answered by the authenticators for a sign-in or a person
/// of the tenant, and by what a case of a simulation says for a person it
/// describes.
#[async_trait::async_trait]
pub trait Means: Send + Sync {
    /// Whether the person has the means for `kind`.
    ///
    /// # Errors
    ///
    /// Returns an error when the answer could not be found.
    async fn has_means(
        &self,
        kind: &str,
        transaction: &AuthTransaction,
    ) -> Result<bool, DomainError>;
}

/// What a condition reads of a sign-in besides the assurance reached.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignInFacts {
    /// The sign-in's application, if any.
    pub application: Option<Uuid>,
    /// The address the sign-in came from, if known.
    pub address: Option<IpAddr>,
    /// Whether the sign-in is a step-up.
    pub step_up: bool,
    /// Facts captured for the sign-in.
    pub signals: crate::api::RiskSignals,
    /// The groups the person is in; `None` when not read, which no
    /// condition on groups holds for.
    pub groups: Option<BTreeSet<Uuid>>,
}

/// Why a step was passed over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassedOver {
    /// Its condition did not hold.
    ConditionFalse,
    /// The person has no means for it.
    NoMeans,
    /// What it proves is carried already: from the session in a step-up,
    /// or by the alternative taken.
    Carried,
    /// Its authenticator is not offered: by the installation, or by the
    /// tenant.
    NotOffered,
}

impl PassedOver {
    /// The word the interfaces say it with.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConditionFalse => "condition_false",
            Self::NoMeans => "no_means",
            Self::Carried => "carried",
            Self::NotOffered => "not_offered",
        }
    }
}

/// What the engine decides of a step when a sign-in reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The step is performed. For a choice, the options offered, in the
    /// flow's order; empty otherwise.
    Performed {
        /// The options offered.
        options: Vec<String>,
    },
    /// The step is passed over.
    PassedOver(PassedOver),
}

/// Why a simulated sign-in could not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CannotComplete {
    /// The methods the person has the means for do not reach what the
    /// sign-in must reach.
    AssuranceNotReachable,
    /// The person may not sign in, or not by Hodor's own ways.
    MayNotSignIn,
}

impl CannotComplete {
    /// The word the interfaces say it with.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AssuranceNotReachable => "assurance_not_reachable",
            Self::MayNotSignIn => "may_not_sign_in",
        }
    }
}

/// What a simulated sign-in is asked to run.
pub struct Simulation<'a> {
    /// The flow.
    pub flow: &'a AuthFlow,
    /// What the person has the means for.
    pub means: &'a dyn Means,
    /// What the conditions read.
    pub facts: SignInFacts,
    /// The person, when one of the tenant's.
    pub candidate: Option<UserId>,
    /// For a step-up, the methods its session carries.
    pub carried: Option<Vec<String>>,
    /// The alternative the person takes, if any.
    pub alternative: Option<String>,
    /// What the sign-in must reach beyond the flow's own minimum.
    pub demanded: Assurance,
    /// Whether the routing rules allow Hodor's own ways: when they do not,
    /// only the alternative of identity providers is offered.
    pub own_ways: bool,
}

impl std::fmt::Debug for Simulation<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Simulation")
            .field("flow", &self.flow.name)
            .field("facts", &self.facts)
            .field("candidate", &self.candidate)
            .field("alternative", &self.alternative)
            .field("demanded", &self.demanded)
            .field("own_ways", &self.own_ways)
            .finish_non_exhaustive()
    }
}

/// What a simulated sign-in decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Simulated {
    /// Each step, by key, in order, with its decision.
    pub steps: Vec<(String, Decision)>,
    /// The alternatives offered, in order.
    pub alternatives: Vec<String>,
    /// The methods the sign-in would ask for, those a step-up's session
    /// carries left out: those of the steps performed, the option chosen
    /// for a choice, and the alternative taken. Empty when it could not
    /// complete.
    pub asked: Vec<String>,
    /// The methods and the assurance the sign-in completes with, or why it
    /// could not.
    pub outcome: Result<(Vec<String>, Assurance), CannotComplete>,
}

/// Interprets flows: checks that a flow is valid and advances
/// transactions through it.
///
/// There is no hand-written sign-in procedure. Every flow, including the
/// built-in one, runs through this engine.
#[derive(Clone, Default)]
pub struct FlowEngine {
    authenticators: BTreeMap<&'static str, Arc<dyn Authenticator>>,
    memberships: Option<Arc<dyn GroupMemberships>>,
    risk: Option<Arc<dyn crate::api::RiskSignalSource>>,
}

impl std::fmt::Debug for FlowEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowEngine")
            .field(
                "authenticators",
                &self.authenticators.keys().collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// The way of signing in that was asked for is not offered: the tenant
/// has not turned it on, or its routing rules do not allow Hodor's own
/// ways for the address.
#[must_use]
pub fn method_not_offered() -> DomainError {
    DomainError::new(
        hodor_kernel::ErrorKind::Forbidden,
        "authentication.method_not_offered",
        "this way of signing in is not offered here",
    )
}

fn invalid_flow(reason: impl Into<String>) -> DomainError {
    DomainError::invalid("authentication.flow_invalid", reason.into())
}

fn unexpected(step: &str) -> DomainError {
    DomainError::invalid(
        "authentication.unexpected_step",
        format!("this sign-in is waiting for the `{step}` step"),
    )
}

/// Live answers: the authenticators of the engine, for a sign-in of the
/// tenant or a person of it.
struct Live<'a> {
    engine: &'a FlowEngine,
    tenant: &'a TenantContext,
}

#[async_trait::async_trait]
impl Means for Live<'_> {
    async fn has_means(
        &self,
        kind: &str,
        transaction: &AuthTransaction,
    ) -> Result<bool, DomainError> {
        match self.engine.authenticators.get(kind) {
            Some(authenticator) => authenticator.has_means(self.tenant, transaction).await,
            None => Ok(false),
        }
    }
}

impl FlowEngine {
    /// Creates an engine that knows no authenticators.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes an authenticator available to flows. A later registration of
    /// the same kind replaces the earlier one.
    #[must_use]
    pub fn with(mut self, authenticator: Arc<dyn Authenticator>) -> Self {
        self.authenticators
            .insert(authenticator.kind(), authenticator);
        self
    }

    /// Supply live signals after the first proof. Simulations supply their own facts.
    #[must_use]
    pub fn with_risk(mut self, source: Arc<dyn crate::api::RiskSignalSource>) -> Self {
        self.risk = Some(source);
        self
    }

    /// Reads the groups of a person through `memberships`, for the
    /// conditions on groups. Without it, no condition on groups holds.
    #[must_use]
    pub fn with_memberships(mut self, memberships: Arc<dyn GroupMemberships>) -> Self {
        self.memberships = Some(memberships);
        self
    }

    /// The means of the people of a tenant, as the authenticators answer
    /// them: for a simulation of a person of the tenant.
    #[must_use]
    pub fn live_means<'a>(&'a self, tenant: &'a TenantContext) -> impl Means + 'a {
        Live {
            engine: self,
            tenant,
        }
    }

    /// What a kind is, for this engine: what its authenticator says when
    /// the engine has one, otherwise what Hodor knows of it.
    fn kind_traits(&self, kind: &str) -> Option<KindTraits> {
        self.authenticators.get(kind).map_or_else(
            || flow_check::known_kind(kind),
            |authenticator| {
                Some(KindTraits {
                    traits: authenticator.traits(),
                    resists_phishing: authenticator.resists_phishing(),
                })
            },
        )
    }

    /// Every rule of what makes a flow valid that `flow` breaks, each with
    /// its code.
    #[must_use]
    pub fn problems(&self, flow: &AuthFlow) -> Vec<Problem> {
        flow_check::rules(flow, &|kind| {
            self.authenticators
                .get(kind)
                .map(|authenticator| KindTraits {
                    traits: authenticator.traits(),
                    resists_phishing: authenticator.resists_phishing(),
                })
        })
    }

    /// Checks a flow against the rules of the specification. The engine
    /// never runs a flow that does not pass.
    ///
    /// # Errors
    ///
    /// Returns an `Invalid` error naming the first rule that is broken.
    pub fn validate(&self, flow: &AuthFlow) -> Result<(), DomainError> {
        match self.problems(flow).into_iter().find(Problem::is_error) {
            Some(problem) => Err(invalid_flow(problem.message)),
            None => Ok(()),
        }
    }

    /// The kinds a flow of the tenant may name: every kind Hodor knows and
    /// every kind of this engine, each with whether the installation offers
    /// it and the tenant has it on.
    ///
    /// # Errors
    ///
    /// Returns whatever error an authenticator reports when asked whether
    /// the tenant offers it.
    pub async fn catalog(&self, tenant: &TenantContext) -> Result<Catalog, DomainError> {
        let mut kinds: Vec<&str> = KNOWN_KINDS.iter().map(|(kind, _)| *kind).collect();
        for kind in self.authenticators.keys() {
            if !kinds.contains(kind) {
                kinds.push(kind);
            }
        }
        let mut catalog = Catalog::default();
        for kind in kinds {
            let Some(traits) = self.kind_traits(kind) else {
                continue;
            };
            let availability = match self.authenticators.get(kind) {
                None => Availability::NotInstalled,
                Some(authenticator) if authenticator.offered(tenant).await? => {
                    Availability::Offered
                }
                Some(_) => Availability::TurnedOff,
            };
            catalog.kinds.push(CatalogKind {
                kind: kind.to_owned(),
                traits,
                availability,
            });
        }
        Ok(catalog)
    }

    /// Whether the engine has the authenticator of `kind` and the tenant
    /// offers it.
    async fn available(&self, tenant: &TenantContext, kind: &str) -> Result<bool, DomainError> {
        match self.authenticators.get(kind) {
            Some(authenticator) => authenticator.offered(tenant).await,
            None => Ok(false),
        }
    }

    /// Runs the current step of a transaction with what was submitted and
    /// records the result in the transaction. The caller stores it.
    ///
    /// `demanded` is the assurance the sign-in must reach beyond the
    /// flow's own minimum, from the tenant's policy. Once a step is
    /// satisfied, the steps after it that are to be passed over are passed
    /// over, so that the step the transaction waits for is always one that
    /// is performed.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` if the transaction is not in progress, `Invalid`
    /// if the input is for another step, `Forbidden` for an alternative the
    /// tenant does not offer, and whatever error the authenticator reports
    /// when the step could not be performed at all. In every error case
    /// the transaction is left unchanged.
    pub async fn submit(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        transaction: &mut AuthTransaction,
        input: &StepInput,
        demanded: Assurance,
        now: Timestamp,
    ) -> Result<Progress, DomainError> {
        self.submit_step(tenant, flow, transaction, input, demanded, now)
            .await
            .map(|submitted| submitted.progress)
    }

    /// The step `key` names among what the transaction may take now: an
    /// alternative while no step has been satisfied, the current step, one
    /// of its substitutes, or one of the options a choice offers. Answers
    /// the step, the kind of authenticator that performs it, and whether
    /// it is an alternative.
    async fn takes<'f>(
        &self,
        tenant: &TenantContext,
        flow: &'f AuthFlow,
        transaction: &AuthTransaction,
        key: &'f str,
        demanded: Assurance,
    ) -> Result<(&'f FlowStep, &'f str, bool), DomainError> {
        let current = flow.steps.get(transaction.snapshot().current_step);
        // An alternative is accepted only while no step has been satisfied.
        let alternative = (transaction.snapshot().current_step == 0)
            .then(|| {
                flow.alternatives
                    .iter()
                    .find(|alternative| alternative.key == key)
            })
            .flatten();
        match (alternative, current) {
            (Some(alternative), _) => Ok((alternative, alternative.authenticator.as_str(), true)),
            (None, Some(step)) if !step.is_choice() && step.key == key => {
                Ok((step, step.authenticator.as_str(), false))
            }
            // A substitute, or an option of a choice, is submitted under its
            // own kind while the sign-in waits for the step.
            (None, Some(step)) if step.substitutes.iter().any(|one| one == key) => {
                Ok((step, key, false))
            }
            (None, Some(step)) if step.options.iter().any(|one| one == key) => {
                let must_reach = flow.minimum_assurance.max(demanded);
                let offered = self
                    .options_offered(tenant, flow, transaction, must_reach)
                    .await?;
                if offered.iter().any(|one| one == key) {
                    Ok((step, key, false))
                } else {
                    Err(unexpected(&step.key))
                }
            }
            (None, Some(step)) => Err(unexpected(&step.key)),
            (None, None) if transaction.snapshot().new_password_required => {
                Err(unexpected("new_password"))
            }
            (None, None) => Err(DomainError::conflict(
                "authentication.no_step_pending",
                "every step of this sign-in is already satisfied",
            )),
        }
    }

    /// Runs the current step as [`Self::submit`] does, and also answers
    /// what the step put in use when it was the enrollment step.
    ///
    /// # Errors
    ///
    /// As [`Self::submit`].
    pub async fn submit_step(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        transaction: &mut AuthTransaction,
        input: &StepInput,
        demanded: Assurance,
        now: Timestamp,
    ) -> Result<Submitted, DomainError> {
        transaction.require_in_progress(now)?;
        let (step, kind, is_alternative) = self
            .takes(tenant, flow, transaction, input.step_key(), demanded)
            .await?;
        let authenticator = if is_alternative {
            // An alternative of a tenant's version that this installation no
            // longer has is one not offered.
            let authenticator = self
                .authenticators
                .get(kind)
                .ok_or_else(method_not_offered)?;
            Self::require_offered(authenticator, tenant).await?;
            authenticator
        } else {
            self.authenticator_of_kind(&step.key, kind)?
        };
        let misbehaved = || {
            DomainError::internal(
                "authentication.authenticator_misbehaved",
                "the sign-in could not continue",
            )
            .with_detail(format!(
                "the authenticator `{kind}` answered in a way its place in the flow does not allow"
            ))
        };
        let before = transaction.clone();
        let mut enrolled = None;
        match authenticator.perform(tenant, transaction, input).await? {
            StepOutcome::Rejected => {
                let attempts_left = transaction.record_rejection();
                let progress = if transaction.snapshot().status == TransactionStatus::Failed {
                    Progress::Failed
                } else {
                    Progress::Rejected { attempts_left }
                };
                return Ok(Submitted {
                    progress,
                    enrolled: None,
                });
            }
            StepOutcome::Authenticated { user } if is_alternative => transaction
                .record_authenticated(user, authenticator.traits().method, flow.required_steps()),
            StepOutcome::Identified {
                candidate,
                identifier_key,
            } if !is_alternative => transaction.record_identified(candidate, identifier_key),
            StepOutcome::Proven if !is_alternative => {
                transaction.record_satisfied(authenticator.traits().method);
            }
            StepOutcome::ProvenWithTemporaryPassword if !is_alternative => {
                transaction.record_satisfied(authenticator.traits().method);
                transaction.record_new_password_required();
            }
            StepOutcome::Enrolled(put_in_use) if !is_alternative => {
                transaction.record_satisfied(authenticator.traits().method);
                enrolled = Some(put_in_use);
            }
            StepOutcome::Authenticated { .. }
            | StepOutcome::Identified { .. }
            | StepOutcome::Proven
            | StepOutcome::ProvenWithTemporaryPassword
            | StepOutcome::Enrolled(_) => return Err(misbehaved()),
        }
        let must_reach = flow.minimum_assurance.max(demanded);
        if let Err(error) = self.pass_over(tenant, flow, transaction, must_reach).await {
            *transaction = before;
            return Err(error);
        }
        let progress = match flow.steps.get(transaction.snapshot().current_step) {
            Some(next) => Progress::Next {
                step: next.key.clone(),
            },
            None => Progress::ReadyToComplete,
        };
        Ok(Submitted { progress, enrolled })
    }

    /// Asks the current step's authenticator for a challenge, keeps it in
    /// the transaction in place of any earlier one, and returns what the
    /// browser needs. While no step has been satisfied, the step may also
    /// be an alternative; while the sign-in waits for a choice, it may be
    /// one of the options offered. The caller stores the transaction.
    ///
    /// `asked` names the step and holds what the person gave with the
    /// request, which only the step's authenticator understands.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` if the transaction is not in progress, `Invalid`
    /// if the step is neither the current step nor an alternative that may
    /// still be taken, or needs no challenge, `Forbidden` for an
    /// alternative the tenant does not offer, and whatever error the
    /// authenticator reports.
    pub async fn challenge(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        transaction: &mut AuthTransaction,
        asked: &ExternalInput,
        demanded: Assurance,
        now: Timestamp,
    ) -> Result<serde_json::Value, DomainError> {
        let step = asked.step.as_str();
        transaction.require_in_progress(now)?;
        let (current, kind, is_alternative) = self
            .takes(tenant, flow, transaction, step, demanded)
            .await?;
        if !is_alternative && !current.is_choice() && current.key != step {
            // A substitute needs no challenge of its own.
            return Err(unexpected(&current.key));
        }
        let authenticator = if is_alternative {
            let authenticator = self
                .authenticators
                .get(kind)
                .ok_or_else(method_not_offered)?;
            Self::require_offered(authenticator, tenant).await?;
            authenticator
        } else {
            self.authenticator_of_kind(&current.key, kind)?
        };
        let made = authenticator
            .challenge(tenant, transaction, asked)
            .await?
            .ok_or_else(|| {
                DomainError::invalid(
                    "authentication.step_has_no_challenge",
                    format!("the `{step}` step needs no challenge"),
                )
            })?;
        if let Some(challenge) = made.challenge {
            transaction.record_challenge(challenge);
        }
        if let Some(begun) = made.enrollment {
            transaction.record_enrollment(begun);
        }
        Ok(made.options)
    }

    /// The keys of the alternatives of `flow` that the tenant offers, in
    /// the order of the flow. An alternative of a tenant's version that
    /// the installation does not have is not offered.
    ///
    /// # Errors
    ///
    /// Returns whatever error an authenticator reports.
    pub async fn offered_alternatives(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
    ) -> Result<Vec<String>, DomainError> {
        let mut offered = Vec::new();
        for alternative in &flow.alternatives {
            if self.available(tenant, &alternative.authenticator).await? {
                offered.push(alternative.key.clone());
            }
        }
        Ok(offered)
    }

    /// The options the choice a transaction waits for offers, in the
    /// flow's order; empty when it waits for a step that is not a choice.
    ///
    /// # Errors
    ///
    /// Returns whatever error an authenticator reports.
    pub async fn options_offered(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        transaction: &AuthTransaction,
        must_reach: Assurance,
    ) -> Result<Vec<String>, DomainError> {
        let index = transaction.snapshot().current_step;
        match flow.steps.get(index) {
            Some(step) if step.is_choice() => {
                let live = Live {
                    engine: self,
                    tenant,
                };
                self.choice_options(tenant, flow, index, transaction, must_reach, &live)
                    .await
            }
            _ => Ok(Vec::new()),
        }
    }

    /// Refuses an alternative the tenant does not offer.
    async fn require_offered(
        authenticator: &Arc<dyn Authenticator>,
        tenant: &TenantContext,
    ) -> Result<(), DomainError> {
        if authenticator.rejects_when_not_offered() || authenticator.offered(tenant).await? {
            Ok(())
        } else {
            Err(method_not_offered())
        }
    }

    /// What a condition reads of a transaction, with the person's groups
    /// read only when the condition asks about groups.
    async fn facts_of(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
        condition: &Condition,
    ) -> Result<SignInFacts, DomainError> {
        let state = transaction.snapshot();
        let groups = match (
            &self.memberships,
            state.candidate,
            mentions_groups(condition),
        ) {
            (Some(memberships), Some(user), true) => {
                Some(memberships.groups_of(tenant, user).await?)
            }
            _ => None,
        };
        Ok(SignInFacts {
            signals: state.signals.unwrap_or_default(),
            application: state.application,
            address: state
                .client
                .address
                .as_deref()
                .and_then(|address| address.parse().ok()),
            step_up: state.raised_session.is_some(),
            groups,
        })
    }

    /// What the engine decides of the step at `index` when the sign-in
    /// reaches it: the one rule by which a sign-in, a simulation and
    /// report-only decide.
    #[allow(clippy::too_many_arguments)]
    async fn decide(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        index: usize,
        transaction: &AuthTransaction,
        must_reach: Assurance,
        facts: &SignInFacts,
        means: &dyn Means,
    ) -> Result<Decision, DomainError> {
        let Some(step) = flow.steps.get(index) else {
            return Ok(Decision::PassedOver(PassedOver::ConditionFalse));
        };
        if let Requirement::Conditional(condition) = &step.requirement
            && !self.holds(condition, transaction, must_reach, facts)
        {
            return Ok(Decision::PassedOver(PassedOver::ConditionFalse));
        }
        if step.requirement.is_required() {
            return Ok(Decision::Performed {
                options: Vec::new(),
            });
        }
        if step.is_choice() {
            let mut any_available = false;
            for option in &step.options {
                any_available |= self.available(tenant, option).await?;
            }
            if !any_available {
                return Ok(Decision::PassedOver(PassedOver::NotOffered));
            }
            let options = self
                .choice_options(tenant, flow, index, transaction, must_reach, means)
                .await?;
            return Ok(if options.is_empty() {
                Decision::PassedOver(PassedOver::NoMeans)
            } else {
                Decision::Performed { options }
            });
        }
        if !self.available(tenant, &step.authenticator).await? {
            return Ok(Decision::PassedOver(PassedOver::NotOffered));
        }
        Ok(
            if means.has_means(&step.authenticator, transaction).await? {
                Decision::Performed {
                    options: Vec::new(),
                }
            } else {
                Decision::PassedOver(PassedOver::NoMeans)
            },
        )
    }

    /// The options of the choice at `index` that are offered: those the
    /// installation and the tenant offer, the person has the means for, and
    /// with which the sign-in can still reach `must_reach`, counting the
    /// methods it counts already, the option's, and those of the later
    /// steps the person has the means for.
    async fn choice_options(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        index: usize,
        transaction: &AuthTransaction,
        must_reach: Assurance,
        means: &dyn Means,
    ) -> Result<Vec<String>, DomainError> {
        let Some(step) = flow.steps.get(index) else {
            return Ok(Vec::new());
        };
        let mut later = Vec::new();
        for next in flow.steps.iter().skip(index + 1) {
            for kind in next.kinds() {
                let performed = next.requirement.is_required()
                    || (self.available(tenant, kind).await?
                        && means.has_means(kind, transaction).await?);
                if performed && let Some(method) = self.method_of(kind) {
                    later.push(method.to_owned());
                }
            }
        }
        let mut offered = Vec::new();
        for option in &step.options {
            if !self.available(tenant, option).await?
                || !means.has_means(option, transaction).await?
            {
                continue;
            }
            let mut methods = transaction.counted_methods();
            methods.extend(self.method_of(option).map(str::to_owned));
            methods.extend(later.iter().cloned());
            if self.assurance_of_methods(&methods) >= Some(must_reach) {
                offered.push(option.clone());
            }
        }
        Ok(offered)
    }

    fn method_of(&self, kind: &str) -> Option<&'static str> {
        self.kind_traits(kind).and_then(|known| known.traits.method)
    }

    /// Passes over the steps from the current one on that are not to be
    /// performed, and stops at the first that is, or at the end.
    async fn pass_over(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        transaction: &mut AuthTransaction,
        must_reach: Assurance,
    ) -> Result<(), DomainError> {
        let live = Live {
            engine: self,
            tenant,
        };
        let state = transaction.snapshot();
        if let (Some(source), Some(user), None) = (&self.risk, state.candidate, state.signals)
            && (state.raised_session.is_some() || !state.satisfied_methods.is_empty())
        {
            let address = state
                .client
                .address
                .as_deref()
                .and_then(|ip| ip.parse().ok());
            let signals = source
                .signals(tenant, user, address, state.started_at)
                .await?;
            transaction.remember_signals(signals);
        }
        while let Some(step) = flow.steps.get(transaction.snapshot().current_step) {
            let facts = match &step.requirement {
                Requirement::Conditional(condition) => {
                    self.facts_of(tenant, transaction, condition).await?
                }
                _ => SignInFacts::default(),
            };
            let decision = self
                .decide(
                    tenant,
                    flow,
                    transaction.snapshot().current_step,
                    transaction,
                    must_reach,
                    &facts,
                    &live,
                )
                .await?;
            if matches!(decision, Decision::Performed { .. }) {
                break;
            }
            transaction.record_passed_over();
        }
        Ok(())
    }

    fn holds(
        &self,
        condition: &Condition,
        transaction: &AuthTransaction,
        must_reach: Assurance,
        facts: &SignInFacts,
    ) -> bool {
        let reached = self.assurance(transaction);
        flow_check::evaluate(condition, &|atom| match atom {
            Condition::AssuranceNotReached => reached < Some(must_reach),
            Condition::MultiFactorNotReached => reached < Some(Assurance::MultiFactor),
            Condition::StrongerAssuranceNeeded => {
                reached < Some(must_reach.max(Assurance::MultiFactor))
            }
            Condition::StepUp => facts.step_up,
            Condition::NewDevice => facts.signals.new_device,
            Condition::TrustedDevice => facts.signals.trusted_device,
            Condition::NewAddress => facts.signals.new_address,
            Condition::NewCountry => facts.signals.new_country,
            Condition::ImpossibleTravel => facts.signals.impossible_travel,
            Condition::PlaceUnknown => facts.signals.place_unknown,

            Condition::ApplicationIn(applications) => facts
                .application
                .is_some_and(|application| applications.contains(&application)),
            Condition::AddressIn(ranges) => facts
                .address
                .is_some_and(|address| ranges.iter().any(|range| range.contains(address))),
            Condition::MemberOf(groups) => facts
                .groups
                .as_ref()
                .is_some_and(|member| groups.iter().any(|group| member.contains(group))),
            Condition::All(_) | Condition::Any(_) | Condition::Not(_) => false,
        })
    }

    /// The assurance a transaction amounts to, from the methods carried
    /// from a session and those satisfied in it, or `None` if nothing was
    /// proved.
    #[must_use]
    pub fn assurance(&self, transaction: &AuthTransaction) -> Option<Assurance> {
        self.assurance_of_methods(&transaction.counted_methods())
    }

    /// The assurance a list of methods amounts to, or `None` if none of
    /// them proves anything. The one table of methods and factors, which
    /// other contexts ask through the service.
    #[must_use]
    pub fn assurance_of_methods(&self, methods: &[String]) -> Option<Assurance> {
        let used: Vec<&Arc<dyn Authenticator>> = self
            .authenticators
            .values()
            .filter(|a| {
                a.traits()
                    .method
                    .is_some_and(|m| methods.iter().any(|given| given == m))
            })
            .collect();
        let factors: BTreeSet<Factor> = used
            .iter()
            .map(|a| a.traits())
            .flat_map(|t| t.factor.into_iter().chain(t.second_factor))
            .collect();
        let resists = used.iter().any(|a| a.resists_phishing());
        flow_check::assurance_of(&factors).map(|reached| {
            if reached == Assurance::MultiFactor && resists {
                Assurance::PhishingResistant
            } else {
                reached
            }
        })
    }

    /// How many steps of `flow`, from the start, a step-up carrying
    /// `carried` has satisfied already: the steps that only establish who
    /// is signing in, and the required steps whose method is carried. When
    /// a carried method is that of an alternative, every required step is
    /// satisfied, as the alternative itself satisfied them.
    #[must_use]
    pub fn satisfied_by(&self, flow: &AuthFlow, carried: &[String]) -> usize {
        let method_of = |step: &FlowStep| {
            self.authenticators
                .get(step.authenticator.as_str())
                .and_then(|a| a.traits().method)
        };
        let through_alternative = flow.alternatives.iter().any(|alternative| {
            method_of(alternative).is_some_and(|m| carried.iter().any(|given| given == m))
        });
        if through_alternative {
            return flow.required_steps();
        }
        flow.steps
            .iter()
            .take(flow.required_steps())
            .take_while(|step| {
                let traits = self
                    .authenticators
                    .get(step.authenticator.as_str())
                    .map(|a| a.traits());
                match traits {
                    Some(traits) if traits.factor.is_none() => true,
                    Some(_) => {
                        method_of(step).is_some_and(|m| carried.iter().any(|given| given == m))
                    }
                    None => false,
                }
            })
            .count()
    }

    /// Whether a transaction can still reach `must_reach`: the methods it
    /// counts, together with those of every remaining step the person has
    /// the means for, amount to it.
    ///
    /// # Errors
    ///
    /// Returns whatever error an authenticator reports when asked whether
    /// the person has the means for its step.
    pub async fn reachable(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        transaction: &AuthTransaction,
        must_reach: Assurance,
    ) -> Result<bool, DomainError> {
        let mut methods = transaction.counted_methods();
        for step in flow.steps.iter().skip(transaction.snapshot().current_step) {
            for kind in step.kinds() {
                let Some(authenticator) = self.authenticators.get(kind) else {
                    continue;
                };
                let performed = step.requirement.is_required()
                    || (authenticator.offered(tenant).await?
                        && authenticator.has_means(tenant, transaction).await?);
                if performed && let Some(method) = authenticator.traits().method {
                    methods.push(method.to_owned());
                }
            }
        }
        Ok(self.assurance_of_methods(&methods) >= Some(must_reach))
    }

    /// Passes over the steps of a step-up that was just started that are
    /// not to be performed, as when a step is satisfied.
    ///
    /// # Errors
    ///
    /// Returns whatever error an authenticator reports.
    pub async fn settle(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        transaction: &mut AuthTransaction,
        demanded: Assurance,
    ) -> Result<(), DomainError> {
        let must_reach = flow.minimum_assurance.max(demanded);
        self.pass_over(tenant, flow, transaction, must_reach).await
    }

    /// What a sign-in would decide, step by step, and how it would end,
    /// without any authenticator performing anything: the person is taken
    /// to answer rightly every step they are asked, and to choose the first
    /// option offered. Nothing is stored, sent or counted.
    ///
    /// # Errors
    ///
    /// Returns whatever error is met reading the person's means or what
    /// the tenant offers.
    pub async fn simulate(
        &self,
        tenant: &TenantContext,
        asked: Simulation<'_>,
    ) -> Result<Simulated, DomainError> {
        let flow = asked.flow;
        let must_reach = flow.minimum_assurance.max(asked.demanded);
        let client = hodor_session::api::ClientInfo {
            address: None,
            description: None,
        };
        let now = time::OffsetDateTime::UNIX_EPOCH;
        let someone = asked
            .candidate
            .unwrap_or_else(|| UserId::from_uuid(Uuid::nil()));
        let mut transaction = match &asked.carried {
            Some(carried) => AuthTransaction::start_step_up(
                flow,
                client,
                [0; 32],
                now,
                hodor_session::api::SessionId::from_uuid(Uuid::nil()),
                someone,
                [0; 32],
                carried.clone(),
                self.satisfied_by(flow, carried),
                None,
            ),
            None => AuthTransaction::start(flow, client, [0; 32], now),
        };
        let mut steps = Vec::new();
        let mut lacking = false;
        let alternatives = self
            .simulated_alternatives(tenant, flow, asked.own_ways)
            .await?;
        let first = transaction.snapshot().current_step;
        for step in flow.steps.iter().take(first) {
            steps.push((step.key.clone(), Decision::PassedOver(PassedOver::Carried)));
        }
        if let Some(alternative) = asked
            .alternative
            .as_deref()
            .filter(|_| asked.carried.is_none())
        {
            let usable = alternatives.iter().any(|offered| offered == alternative)
                && asked.means.has_means(alternative, &transaction).await?;
            if usable {
                transaction.record_authenticated(
                    someone,
                    self.method_of(alternative),
                    flow.required_steps(),
                );
                for step in flow.steps.iter().take(flow.required_steps()) {
                    steps.push((step.key.clone(), Decision::PassedOver(PassedOver::Carried)));
                }
            } else {
                lacking = true;
            }
        }
        if !asked.own_ways && transaction.snapshot().current_step < flow.required_steps() {
            lacking = true;
        }
        while let Some(step) = flow.steps.get(transaction.snapshot().current_step) {
            let index = transaction.snapshot().current_step;
            let decision = self
                .decide(
                    tenant,
                    flow,
                    index,
                    &transaction,
                    must_reach,
                    &asked.facts,
                    asked.means,
                )
                .await?;
            match &decision {
                Decision::PassedOver(_) => transaction.record_passed_over(),
                Decision::Performed { options } => {
                    let kind = options
                        .first()
                        .map_or(step.authenticator.as_str(), String::as_str);
                    let traits = self.kind_traits(kind).map(|known| known.traits);
                    let has = self.available(tenant, kind).await?
                        && asked.means.has_means(kind, &transaction).await?;
                    match traits {
                        Some(traits) if traits.identifies && traits.factor.is_none() => {
                            transaction.record_identified(asked.candidate, [0; 32]);
                        }
                        Some(traits) if has => transaction.record_satisfied(traits.method),
                        _ => {
                            lacking = true;
                            transaction.record_passed_over();
                        }
                    }
                }
            }
            steps.push((step.key.clone(), decision));
        }
        let reached = self.assurance(&transaction);
        let outcome = match reached {
            Some(assurance) if !lacking && assurance >= must_reach => {
                Ok((transaction.counted_methods(), assurance))
            }
            _ if !asked.own_ways => Err(CannotComplete::MayNotSignIn),
            _ => Err(CannotComplete::AssuranceNotReachable),
        };
        let asked_methods = if outcome.is_ok() {
            transaction.snapshot().satisfied_methods.clone()
        } else {
            Vec::new()
        };
        Ok(Simulated {
            steps,
            alternatives,
            asked: asked_methods,
            outcome,
        })
    }

    async fn simulated_alternatives(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        own_ways: bool,
    ) -> Result<Vec<String>, DomainError> {
        let offered = self.offered_alternatives(tenant, flow).await?;
        Ok(offered
            .into_iter()
            .filter(|alternative| own_ways || alternative == "external")
            .collect())
    }

    fn authenticator_of_kind(
        &self,
        step: &str,
        kind: &str,
    ) -> Result<&Arc<dyn Authenticator>, DomainError> {
        self.authenticators.get(kind).ok_or_else(|| {
            invalid_flow(format!(
                "the step `{step}` names the unknown authenticator `{kind}`"
            ))
        })
    }
}

/// Whether a condition asks about groups, so that the person's groups are
/// read only then.
fn mentions_groups(condition: &Condition) -> bool {
    match condition {
        Condition::MemberOf(_) => true,
        Condition::All(each) | Condition::Any(each) => each.iter().any(mentions_groups),
        Condition::Not(inner) => mentions_groups(inner),
        _ => false,
    }
}
