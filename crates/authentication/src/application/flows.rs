//! Editing a tenant's sign-in flow: versions, their checks, simulation,
//! report-only, publication and rollback.
//!
//! Specified in `docs/architecture/contexts/authentication.md`, "Editing a
//! tenant's flow", and Decision 0135. The engine decides; this service
//! keeps the versions, reads what the installation, the tenant and its
//! people have, and records what happened.

use crate::application::ports::{
    Administrators, FlowApplications, FlowReportStore, FlowStore, RecordBudget, RecordFilter,
    RoutingQuestion, SignInRouting,
};
use crate::application::routing::{Routing, own_address, own_ways_allowed};
use crate::domain::engine::{
    CannotComplete, FlowEngine, GroupMemberships, Means, SignInFacts, Simulated, Simulation,
};
use crate::domain::event::AuthenticationEvent;
use crate::domain::flow::AuthFlow;
use crate::domain::flow_check::{self, Availability, Catalog, Known, Problem};
use crate::domain::flow_document::{FlowDocument, LARGEST_DOCUMENT};
use crate::domain::flow_version::{
    Comparison, Ended, FlowRef, FlowReportRecord, FlowVersion, MOST_DRAFTS, MOST_RECORDS,
    MOST_VERSIONS, Publication, RECORDS_KEPT, REPORT_ONLY_DAYS, ReportOnlyRun, RunEnd,
    TenantFlowSnapshot, report_only_not_running, report_only_running, version_changed,
    version_not_found,
};
use crate::domain::transaction::AuthTransaction;
use hodor_identity::api::{GroupService, IdentityService};
use hodor_kernel::{
    Actor, Caller, Clock, Cursor, Digest, DomainError, ErrorKind, EventEnvelope, EventMetadata,
    GroupId, Page, PageRequest, TenantContext, Timestamp, UnitOfWork, UnitOfWorkFactory, UserId,
};
use hodor_session::api::Assurance;
use hodor_tenant::api::{AssuranceRequirement, SecondFactorPolicy, TenantService};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use time::Duration;
use uuid::Uuid;

/// The most administrators the check against locking out reads.
pub(crate) const MOST_ADMINISTRATORS: usize = 500;
/// The most cases of one simulation.
pub const MOST_CASES: usize = 20;
/// How long a record of report-only may take before it is not made.
pub(crate) const RECORD_BUDGET: std::time::Duration = std::time::Duration::from_millis(100);

/// What the flows' use cases need.
#[derive(Clone)]
pub struct FlowPorts {
    /// Opens units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// The flow, its versions and publications.
    pub flows: Arc<dyn FlowStore>,
    /// The records of report-only.
    pub reports: Arc<dyn FlowReportStore>,
    /// Who could repair the flow.
    pub administrators: Arc<dyn Administrators>,
    /// The tenant's applications, for conditions and simulations.
    pub applications: Option<Arc<dyn FlowApplications>>,
    /// The people.
    pub identity: IdentityService,
    /// The groups, for conditions and simulations.
    pub groups: Option<GroupService>,
    /// The tenant's settings.
    pub tenants: TenantService,
    /// Makes digests.
    pub digest: Arc<dyn Digest>,
    /// Tells the time.
    pub clock: Arc<dyn Clock>,
}

/// The versions kept in memory, by tenant and number.
type Runnable = HashMap<(Uuid, u32), Arc<AuthFlow>>;

impl std::fmt::Debug for FlowPorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowPorts").finish_non_exhaustive()
    }
}

/// The use cases of a tenant's flow.
#[derive(Clone)]
pub struct FlowService {
    ports: FlowPorts,
    engine: FlowEngine,
    built_in: Arc<AuthFlow>,
    routing: Routing,
    budget: Option<Arc<dyn RecordBudget>>,
    /// Versions as the engine runs them, by tenant and number: a version
    /// that can run never changes.
    cache: Arc<Mutex<Runnable>>,
}

impl std::fmt::Debug for FlowService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowService").finish_non_exhaustive()
    }
}

/// The groups of a person through the identity context.
#[async_trait::async_trait]
impl GroupMemberships for GroupService {
    async fn groups_of(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<BTreeSet<Uuid>, DomainError> {
        Ok(self
            .effective_groups(tenant, user)
            .await?
            .into_iter()
            .map(|group| group.as_uuid())
            .collect())
    }
}

/// What `GET /flow` answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRead {
    /// What is in force.
    pub in_force: FlowRef,
    /// The run of report-only, while it runs.
    pub report_only: Option<ReportOnlyRun>,
    /// The latest publication.
    pub latest_publication: Option<Publication>,
}

/// A version with whether it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRead {
    /// The version.
    pub version: FlowVersion,
    /// Whether it is in force.
    pub in_force: bool,
    /// Whether it runs in report-only.
    pub in_report_only: bool,
}

/// What a version is drafted from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DraftSource {
    /// A document.
    Document(FlowDocument),
    /// The document of a version, or of the built-in flow.
    From(FlowRef),
}

/// A version's report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The version.
    pub number: u32,
    /// Its digest.
    pub digest: [u8; 32],
    /// Every problem.
    pub problems: Vec<Problem>,
}

impl Report {
    /// Whether no problem is an error.
    #[must_use]
    pub fn valid(&self) -> bool {
        !self.problems.iter().any(Problem::is_error)
    }
}

/// Why a publication, a rollback or a start of report-only was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The version's report has errors.
    Invalid(Vec<Problem>),
    /// No administrator, or not the person publishing, could sign in; the
    /// administrators who could not.
    LockedOut(Vec<UserId>),
}

impl Refusal {
    /// The error the refusal is answered with.
    #[must_use]
    pub fn error(&self) -> DomainError {
        match self {
            Self::Invalid(_) => DomainError::invalid(
                "authentication.flow_invalid",
                "the version has errors; read its report",
            ),
            Self::LockedOut(_) => DomainError::invalid(
                "authentication.flow_would_lock_out",
                "no administrator who can repair the flow, or not the person publishing, could \
                 sign in under this version",
            ),
        }
    }
}

/// A person of a case of a simulation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CasePerson {
    /// A user of the tenant, whose means are read as they are now.
    User(UserId),
    /// A person described by their means and groups alone.
    Described {
        /// `password`, `totp`, `webauthn`, `passkey`, `recovery_code`,
        /// `external` and the like.
        means: Vec<String>,
        /// The groups they are in.
        groups: Vec<Uuid>,
    },
}

/// The context of a case of a simulation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaseContext {
    /// The application, if any.
    pub application: Option<Uuid>,
    /// The address the sign-in comes from.
    pub address: Option<String>,
    /// The levels asked for.
    pub acr_values: Option<String>,
    /// How old the session may be, in seconds; 0 counts nothing carried.
    pub max_age: Option<u64>,
    /// Whether it is a step-up.
    pub step_up: bool,
    /// Risk facts supplied for a simulation.
    pub signals: crate::api::RiskSignals,
    /// The methods a step-up's session carries.
    pub carried: Vec<String>,
    /// The alternative the person uses, if any.
    pub alternative: Option<String>,
}

/// A case of a simulation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulationCase {
    /// Who.
    pub person: CasePerson,
    /// In which context.
    pub context: CaseContext,
}

/// What a flow decided for a case, with the tenant's `acr` reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseOutcome {
    /// What the engine decided.
    pub simulated: Simulated,
    /// The tenant's level reached, when it completes.
    pub acr: Option<String>,
}

/// The answer to a case: what the version and the flow in force decide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseResult {
    /// The version simulated.
    pub version: CaseOutcome,
    /// The flow in force.
    pub in_force: CaseOutcome,
    /// Whether they differ.
    pub differs: bool,
}

/// What `GET /flow/report-only/results` answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Results {
    /// The run the records belong to, running or the latest while kept.
    pub run: Option<ReportOnlyRun>,
    /// What is in force.
    pub in_force: FlowRef,
    /// How many records of each comparison, for the whole run.
    pub summary: Vec<(Comparison, u64)>,
    /// One page of records.
    pub page: Page<FlowReportRecord>,
}

/// The records of report-only to read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResultsFilter {
    /// Only those of this comparison.
    pub comparison: Option<Comparison>,
    /// Only those of this application.
    pub application: Option<Uuid>,
}

/// The person acting, `None` for `hodor-cli` and Hodor itself.
const fn user_of(actor: Actor) -> Option<UserId> {
    match actor {
        Actor::User(user) => Some(user),
        _ => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn simulation_invalid(message: impl Into<std::borrow::Cow<'static, str>>) -> DomainError {
    DomainError::invalid("authentication.flow_simulation_invalid", message)
}

fn assurance_of_requirement(requirement: AssuranceRequirement) -> Assurance {
    match requirement {
        AssuranceRequirement::SingleFactor => Assurance::SingleFactor,
        AssuranceRequirement::MultiFactor => Assurance::MultiFactor,
        AssuranceRequirement::PhishingResistant => Assurance::PhishingResistant,
    }
}

fn requirement_of_assurance(assurance: Assurance) -> AssuranceRequirement {
    match assurance {
        Assurance::SingleFactor => AssuranceRequirement::SingleFactor,
        Assurance::MultiFactor => AssuranceRequirement::MultiFactor,
        Assurance::PhishingResistant => AssuranceRequirement::PhishingResistant,
    }
}

/// The means of a person a case describes.
struct Described {
    means: BTreeSet<String>,
    enrollable: bool,
}

#[async_trait::async_trait]
impl Means for Described {
    async fn has_means(
        &self,
        kind: &str,
        transaction: &AuthTransaction,
    ) -> Result<bool, DomainError> {
        let state = transaction.snapshot();
        Ok(match kind {
            "identifier" | "email_code" | "email_link" => true,
            // A code by text message in place of the identifier needs the
            // number a person has.
            "text_message_code" => self.means.contains("text_message"),
            "enrollment" => {
                self.enrollable
                    && state.raised_session.is_none()
                    && !state.satisfied_methods.is_empty()
                    && !["totp", "webauthn", "passkey", "hotp", "text_message"]
                        .iter()
                        .any(|factor| self.means.contains(*factor))
            }
            other => self.means.contains(other),
        })
    }
}

impl FlowService {
    /// Wires the use cases. `built_in` is the flow the server builds from
    /// what the installation offers.
    #[must_use]
    pub fn new(ports: FlowPorts, engine: FlowEngine, built_in: AuthFlow) -> Self {
        let engine = match &ports.groups {
            Some(groups) => engine.with_memberships(Arc::new(groups.clone())),
            None => engine,
        };
        Self {
            ports,
            engine,
            built_in: Arc::new(built_in),
            routing: None,
            budget: None,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Asks the routing rules whether a person may use Hodor's own ways,
    /// in simulations and the check against locking out.
    #[must_use]
    pub fn with_routing(mut self, routing: Arc<dyn SignInRouting>) -> Self {
        self.routing = Some(routing);
        self
    }

    /// Makes each record of report-only within `budget`, which is told of
    /// each record not made. Without it, a record is made with no bound
    /// and a failure is dropped.
    #[must_use]
    pub fn with_budget(mut self, budget: Arc<dyn RecordBudget>) -> Self {
        self.budget = Some(budget);
        self
    }

    /// The built-in flow.
    #[must_use]
    pub fn built_in_flow(&self) -> Arc<AuthFlow> {
        self.built_in.clone()
    }

    /// The engine the flows run on, with the groups of people read.
    #[must_use]
    pub fn engine(&self) -> &FlowEngine {
        &self.engine
    }

    /// The built-in flow as a document.
    #[must_use]
    pub fn built_in(&self) -> FlowDocument {
        FlowDocument::of(&self.built_in, "The built-in flow of this installation")
    }

    fn now(&self) -> Timestamp {
        self.ports.clock.now()
    }

    fn digest_of(&self, document: &FlowDocument) -> [u8; 32] {
        self.ports.digest.sha256(&document.canonical())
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
            self.ports.clock.as_ref(),
        );
        uow.record_event(EventEnvelope::new(metadata, event)?);
        Ok(())
    }

    /// The flow a sign-in of the tenant starts on now: the version in
    /// force, read from the tenant's one row, or the built-in flow.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn in_force(&self, tenant: &TenantContext) -> Result<Arc<AuthFlow>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let number = self
            .ports
            .flows
            .flow(uow.as_mut())
            .await?
            .and_then(|flow| flow.in_force);
        match number {
            Some(number) => self.runnable(uow.as_mut(), tenant, number).await,
            None => Ok(self.built_in.clone()),
        }
    }

    /// The flow a sign-in named when it started: `built-in`, or the
    /// tenant's version of this number.
    ///
    /// # Errors
    ///
    /// `NotFound` for a version the tenant does not have; another error if
    /// storage fails.
    pub async fn flow_named(
        &self,
        tenant: &TenantContext,
        name: &str,
        number: u32,
    ) -> Result<Arc<AuthFlow>, DomainError> {
        if name != crate::domain::flow::TENANT {
            return Ok(self.built_in.clone());
        }
        if let Some(flow) = self.cached(tenant, number) {
            return Ok(flow);
        }
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.runnable(uow.as_mut(), tenant, number).await
    }

    fn cached(&self, tenant: &TenantContext, number: u32) -> Option<Arc<AuthFlow>> {
        let key = (tenant.tenant_id().as_uuid(), number);
        self.cache
            .lock()
            .ok()
            .and_then(|cache| cache.get(&key).cloned())
    }

    /// A version as the engine runs it, kept in memory once it is final.
    async fn runnable(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: &TenantContext,
        number: u32,
    ) -> Result<Arc<AuthFlow>, DomainError> {
        if let Some(flow) = self.cached(tenant, number) {
            return Ok(flow);
        }
        let version = self
            .ports
            .flows
            .version(uow, number)
            .await?
            .ok_or_else(version_not_found)?;
        let flow = Arc::new(version.snapshot().document.to_flow(number));
        if version.is_final()
            && let Ok(mut cache) = self.cache.lock()
        {
            cache.insert((tenant.tenant_id().as_uuid(), number), flow.clone());
        }
        Ok(flow)
    }

    async fn flow_row(&self, uow: &mut dyn UnitOfWork) -> Result<TenantFlowSnapshot, DomainError> {
        Ok(self
            .ports
            .flows
            .flow(uow)
            .await?
            .unwrap_or_else(|| TenantFlowSnapshot::new(self.now())))
    }

    async fn latest_publication(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Option<Publication>, DomainError> {
        Ok(self
            .ports
            .flows
            .publications(uow, None, 1)
            .await?
            .into_iter()
            .next())
    }

    /// What is in force, what runs in report-only, and the latest
    /// publication.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn read(&self, tenant: &TenantContext) -> Result<FlowRead, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let flow = self.flow_row(uow.as_mut()).await?;
        let latest_publication = self.latest_publication(uow.as_mut()).await?;
        Ok(FlowRead {
            in_force: flow.in_force(),
            report_only: flow.running(self.now()),
            latest_publication,
        })
    }

    /// The methods the version in force names that the tenant has turned
    /// off, in the order the version names them, with its number: what
    /// the security posture reports as `flow_method_turned_off`. `None`
    /// while the built-in flow is in force or the version names none.
    ///
    /// # Errors
    ///
    /// Returns an error if storage or the tenant's settings cannot be read.
    pub async fn turned_off_in_force(
        &self,
        tenant: &TenantContext,
    ) -> Result<Option<(u32, Vec<String>)>, DomainError> {
        let FlowRef::Version(number) = self.read(tenant).await?.in_force else {
            return Ok(None);
        };
        let read = self.version(tenant, number).await?;
        let document = &read.version.snapshot().document;
        let catalog = self.catalog(tenant).await?;
        let mut turned_off: Vec<String> = Vec::new();
        let named = document
            .steps
            .iter()
            .flat_map(|step| {
                step.kinds()
                    .into_iter()
                    .chain(step.substitutes.iter().map(String::as_str))
            })
            .chain(
                document
                    .alternatives
                    .iter()
                    .map(|alternative| alternative.authenticator.as_str()),
            );
        for kind in named {
            let off = catalog
                .get(kind)
                .is_some_and(|known| known.availability == Availability::TurnedOff);
            if off && !turned_off.iter().any(|seen| seen == kind) {
                turned_off.push(kind.to_owned());
            }
        }
        Ok((!turned_off.is_empty()).then_some((number, turned_off)))
    }

    /// The kinds of authenticator a version may name, as the installation
    /// and the tenant offer them now.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant's settings cannot be read.
    pub async fn catalog(&self, tenant: &TenantContext) -> Result<Catalog, DomainError> {
        self.engine.catalog(tenant).await
    }

    /// The publications, newest first.
    ///
    /// # Errors
    ///
    /// `Invalid` with `request.cursor_invalid` for a cursor this service
    /// did not make; another error if storage fails.
    pub async fn publications(
        &self,
        tenant: &TenantContext,
        page: &PageRequest,
    ) -> Result<Page<Publication>, DomainError> {
        let before = number_cursor(page.cursor())?;
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let mut items = self
            .ports
            .flows
            .publications(uow.as_mut(), before, page.limit() + 1)
            .await?;
        let next_cursor = paged(&mut items, page.limit(), |last| last.sequence);
        Ok(Page { items, next_cursor })
    }

    /// The versions, newest first, without whether each runs.
    ///
    /// # Errors
    ///
    /// As [`Self::publications`].
    pub async fn versions(
        &self,
        tenant: &TenantContext,
        page: &PageRequest,
    ) -> Result<Page<VersionRead>, DomainError> {
        let before = number_cursor(page.cursor())?;
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let flow = self.flow_row(uow.as_mut()).await?;
        let mut items = self
            .ports
            .flows
            .versions(uow.as_mut(), before, page.limit() + 1)
            .await?;
        let next_cursor = paged(&mut items, page.limit(), FlowVersion::number);
        let now = self.now();
        Ok(Page {
            items: items
                .into_iter()
                .map(|version| self.read_of(&flow, version, now))
                .collect(),
            next_cursor,
        })
    }

    #[allow(clippy::unused_self)]
    fn read_of(
        &self,
        flow: &TenantFlowSnapshot,
        version: FlowVersion,
        now: Timestamp,
    ) -> VersionRead {
        VersionRead {
            in_force: flow.in_force == Some(version.number()),
            in_report_only: flow
                .running(now)
                .is_some_and(|run| run.version == version.number()),
            version,
        }
    }

    /// One version.
    ///
    /// # Errors
    ///
    /// `NotFound` with `authentication.flow_version_not_found`; another
    /// error if storage fails.
    pub async fn version(
        &self,
        tenant: &TenantContext,
        number: u32,
    ) -> Result<VersionRead, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let flow = self.flow_row(uow.as_mut()).await?;
        let version = self
            .ports
            .flows
            .version(uow.as_mut(), number)
            .await?
            .ok_or_else(version_not_found)?;
        Ok(self.read_of(&flow, version, self.now()))
    }

    fn document_fits(document: &FlowDocument) -> Result<(), DomainError> {
        if document.canonical().len() > LARGEST_DOCUMENT {
            return Err(DomainError::invalid(
                "request.body_too_large",
                "a document is at most 32 kibibytes",
            ));
        }
        Ok(())
    }

    /// Drafts a version, kept even when its report has errors.
    ///
    /// # Errors
    ///
    /// `NotFound` for a version to start from that the tenant does not
    /// have, `Conflict` with `authentication.too_many_flow_versions` past
    /// 20 drafts or 500 versions, `Invalid` with `request.body_too_large`
    /// for a document past 32 kibibytes; another error if storage fails.
    pub async fn draft(
        &self,
        tenant: &TenantContext,
        source: DraftSource,
        caller: Caller,
    ) -> Result<VersionRead, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let (document, drafted_from) = match source {
            DraftSource::Document(document) => (document, None),
            DraftSource::From(FlowRef::BuiltIn) => (self.built_in(), Some(FlowRef::BuiltIn)),
            DraftSource::From(FlowRef::Version(number)) => {
                let from = self
                    .ports
                    .flows
                    .version(uow.as_mut(), number)
                    .await?
                    .ok_or_else(version_not_found)?;
                (
                    from.snapshot().document.clone(),
                    Some(FlowRef::Version(number)),
                )
            }
        };
        Self::document_fits(&document)?;
        let (drafts, versions) = self.ports.flows.counts(uow.as_mut()).await?;
        if drafts >= MOST_DRAFTS || versions >= MOST_VERSIONS {
            return Err(DomainError::conflict(
                "authentication.too_many_flow_versions",
                "a tenant holds at most 20 drafts and 500 versions; remove a draft",
            ));
        }
        let mut flow = self.flow_row(uow.as_mut()).await?;
        let number = flow.next_version;
        flow.next_version += 1;
        self.ports.flows.save_flow(uow.as_mut(), &flow).await?;
        let digest = self.digest_of(&document);
        let version = FlowVersion::draft(
            number,
            document,
            digest,
            drafted_from,
            user_of(caller.actor),
            self.now(),
        );
        self.ports
            .flows
            .insert_version(uow.as_mut(), &version)
            .await?;
        self.record(
            uow.as_mut(),
            caller,
            &AuthenticationEvent::FlowVersionDrafted {
                flow_version: number,
                digest: hex(&digest),
                drafted_from,
            },
        )?;
        uow.commit().await?;
        self.version(tenant, number).await
    }

    /// Replaces a draft's document.
    ///
    /// # Errors
    ///
    /// `NotFound`, `Conflict` with `authentication.flow_version_final` for
    /// a final version, `Invalid` with `request.body_too_large`; another
    /// error if storage fails.
    pub async fn change(
        &self,
        tenant: &TenantContext,
        number: u32,
        document: FlowDocument,
        caller: Caller,
    ) -> Result<VersionRead, DomainError> {
        Self::document_fits(&document)?;
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let mut version = self
            .ports
            .flows
            .version(uow.as_mut(), number)
            .await?
            .ok_or_else(version_not_found)?;
        let digest = self.digest_of(&document);
        version.change(document, digest, self.now())?;
        self.ports
            .flows
            .update_version(uow.as_mut(), &version)
            .await?;
        self.record(
            uow.as_mut(),
            caller,
            &AuthenticationEvent::FlowVersionChanged {
                flow_version: number,
                digest: hex(&digest),
            },
        )?;
        uow.commit().await?;
        self.version(tenant, number).await
    }

    /// Removes a draft.
    ///
    /// # Errors
    ///
    /// `NotFound`, `Conflict` with `authentication.flow_version_final`;
    /// another error if storage fails.
    pub async fn remove(
        &self,
        tenant: &TenantContext,
        number: u32,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let version = self
            .ports
            .flows
            .version(uow.as_mut(), number)
            .await?
            .ok_or_else(version_not_found)?;
        if version.is_final() {
            return Err(crate::domain::flow_version::version_final());
        }
        self.ports
            .flows
            .remove_version(uow.as_mut(), number)
            .await?;
        self.record(
            uow.as_mut(),
            caller,
            &AuthenticationEvent::FlowVersionRemoved {
                flow_version: number,
            },
        )?;
        uow.commit().await
    }

    /// What the tenant has among what a document names.
    async fn known(
        &self,
        tenant: &TenantContext,
        document: &FlowDocument,
    ) -> Result<Known, DomainError> {
        let (applications, groups) = document.named();
        let applications = match (&self.ports.applications, applications.is_empty()) {
            (Some(port), false) => port.existing(tenant, &applications).await?,
            _ => Vec::new(),
        };
        let mut existing = BTreeSet::new();
        if let Some(service) = &self.ports.groups {
            for group in groups {
                match service.get(tenant, GroupId::from_uuid(group)).await {
                    Ok(_) => {
                        existing.insert(group);
                    }
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(Known {
            applications: applications.into_iter().collect(),
            groups: existing,
        })
    }

    /// Every problem of a document against the installation and the tenant
    /// as they are now, and the administrators who could not sign in under
    /// it, each named.
    async fn problems(
        &self,
        tenant: &TenantContext,
        number: u32,
        document: &FlowDocument,
    ) -> Result<(Vec<Problem>, Vec<UserId>, Vec<UserId>), DomainError> {
        let catalog = self.engine.catalog(tenant).await?;
        let known = self.known(tenant, document).await?;
        let mut problems = flow_check::check(document, &catalog, &known);
        let (could, could_not) = if problems.iter().any(Problem::is_error) {
            (Vec::new(), Vec::new())
        } else {
            self.administrators_under(tenant, &document.to_flow(number))
                .await?
        };
        if !could_not.is_empty() {
            problems.push(Problem::locked_out(could_not.clone()));
        }
        Ok((problems, could, could_not))
    }

    /// A version's report, checked now.
    ///
    /// # Errors
    ///
    /// `NotFound`; another error if storage or a dependency fails.
    pub async fn report(&self, tenant: &TenantContext, number: u32) -> Result<Report, DomainError> {
        let read = self.version(tenant, number).await?;
        let snapshot = read.version.snapshot();
        let (problems, _, _) = self.problems(tenant, number, &snapshot.document).await?;
        Ok(Report {
            number,
            digest: snapshot.digest,
            problems,
        })
    }

    /// What the tenant requires of a sign-in beyond a flow's minimum: its
    /// second factor policy, and for the console its administrator session
    /// policy.
    async fn policy(
        &self,
        tenant: &TenantContext,
        console: bool,
    ) -> Result<Assurance, DomainError> {
        let settings = self
            .ports
            .tenants
            .get(tenant)
            .await?
            .snapshot()
            .settings
            .clone();
        let mut demanded = match settings.authentication.second_factor {
            SecondFactorPolicy::NotRequired => Assurance::SingleFactor,
            SecondFactorPolicy::Required => Assurance::MultiFactor,
        };
        if console && settings.administrator_sessions.phishing_resistant_required {
            demanded = Assurance::PhishingResistant;
        }
        Ok(demanded)
    }

    /// The administrators who could sign in to the console under `flow`
    /// with the means they have now, and those who could not.
    async fn administrators_under(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
    ) -> Result<(Vec<UserId>, Vec<UserId>), DomainError> {
        let administrators = self
            .ports
            .administrators
            .who_edit_flows(tenant, MOST_ADMINISTRATORS)
            .await?;
        let demanded = self.policy(tenant, true).await?;
        let mut could = Vec::new();
        let mut could_not = Vec::new();
        for user in administrators {
            if self.could_sign_in(tenant, flow, user, demanded).await? {
                could.push(user);
            } else {
                could_not.push(user);
            }
        }
        Ok((could, could_not))
    }

    async fn could_sign_in(
        &self,
        tenant: &TenantContext,
        flow: &AuthFlow,
        user: UserId,
        demanded: Assurance,
    ) -> Result<bool, DomainError> {
        let person = match self.ports.identity.get(tenant, user).await {
            Ok(person) if person.may_sign_in() => person,
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let address = own_address(&person);
        let question = RoutingQuestion {
            address: address.as_deref(),
            application: None,
            client_address: None,
        };
        let own_ways = own_ways_allowed(&self.routing, tenant, question).await?;
        let groups = self.groups_of(tenant, user).await?;
        let means = self.engine.live_means(tenant);
        let mut ways: Vec<Option<String>> = vec![None];
        ways.extend(
            self.engine
                .offered_alternatives(tenant, flow)
                .await?
                .into_iter()
                .map(Some),
        );
        for alternative in ways {
            let simulated = self
                .engine
                .simulate(
                    tenant,
                    Simulation {
                        flow,
                        means: &means,
                        facts: SignInFacts {
                            groups: Some(groups.clone()),
                            ..SignInFacts::default()
                        },
                        candidate: Some(user),
                        carried: None,
                        alternative,
                        demanded,
                        own_ways,
                    },
                )
                .await?;
            if simulated.outcome.is_ok() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn groups_of(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<BTreeSet<Uuid>, DomainError> {
        match &self.ports.groups {
            Some(groups) => groups.groups_of(tenant, user).await,
            None => Ok(BTreeSet::new()),
        }
    }

    /// What a version and the flow in force decide for each case, keeping
    /// and sending nothing. Naming people of the tenant is recorded.
    ///
    /// # Errors
    ///
    /// `NotFound` for a version the tenant does not have, `Invalid` with
    /// `authentication.flow_simulation_invalid` for no case or more than
    /// 20, a user or an application the tenant does not have, an address
    /// that is not one or a level the tenant does not have; another error
    /// if a dependency fails.
    pub async fn simulate(
        &self,
        tenant: &TenantContext,
        number: u32,
        cases: Vec<SimulationCase>,
        caller: Caller,
    ) -> Result<Vec<CaseResult>, DomainError> {
        if cases.is_empty() || cases.len() > MOST_CASES {
            return Err(simulation_invalid("a simulation takes 1 to 20 cases"));
        }
        let read = self.version(tenant, number).await?;
        let version = read.version.snapshot().document.to_flow(number);
        let in_force = self.in_force(tenant).await?;
        let settings = self
            .ports
            .tenants
            .get(tenant)
            .await?
            .snapshot()
            .settings
            .clone();
        let levels = settings.authentication.assurance_levels.clone();
        let policy = self.policy(tenant, false).await?;
        let applications: Vec<Uuid> = cases
            .iter()
            .filter_map(|case| case.context.application)
            .collect();
        if !applications.is_empty() {
            let existing = match &self.ports.applications {
                Some(port) => port.existing(tenant, &applications).await?,
                None => Vec::new(),
            };
            if applications.iter().any(|one| !existing.contains(one)) {
                return Err(simulation_invalid("the tenant has no such application"));
            }
        }
        let mut targets = Vec::new();
        let mut results = Vec::new();
        for case in cases {
            let mut demanded = policy;
            if let Some(acr_values) = &case.context.acr_values {
                let asked = levels
                    .asked(acr_values)
                    .ok_or_else(|| simulation_invalid("acr_values names no level of the tenant"))?;
                demanded = demanded.max(assurance_of_requirement(asked));
            }
            let address = match &case.context.address {
                Some(written) => Some(
                    written
                        .parse::<std::net::IpAddr>()
                        .map_err(|_| simulation_invalid("the address is not an address"))?,
                ),
                None => None,
            };
            if let CasePerson::User(user) = &case.person {
                targets.push(*user);
            }
            let (version_outcome, in_force_outcome) = self
                .simulate_case(
                    tenant,
                    &case,
                    address,
                    demanded,
                    [&version, in_force.as_ref()],
                )
                .await?;
            let acr = |outcome: &Simulated| match &outcome.outcome {
                Ok((_, assurance)) => levels
                    .reached(requirement_of_assurance(*assurance))
                    .map(str::to_owned),
                Err(_) => None,
            };
            let differs = version_outcome.outcome != in_force_outcome.outcome
                || version_outcome.alternatives != in_force_outcome.alternatives;
            results.push(CaseResult {
                version: CaseOutcome {
                    acr: acr(&version_outcome),
                    simulated: version_outcome,
                },
                in_force: CaseOutcome {
                    acr: acr(&in_force_outcome),
                    simulated: in_force_outcome,
                },
                differs,
            });
        }
        if !targets.is_empty() {
            let mut uow = self.ports.units_of_work.begin(tenant).await?;
            self.record(
                uow.as_mut(),
                caller,
                &AuthenticationEvent::FlowSimulated {
                    flow_version: number,
                    cases: results.len(),
                    targets,
                },
            )?;
            uow.commit().await?;
        }
        Ok(results)
    }

    async fn simulate_case(
        &self,
        tenant: &TenantContext,
        case: &SimulationCase,
        address: Option<std::net::IpAddr>,
        demanded: Assurance,
        flows: [&AuthFlow; 2],
    ) -> Result<(Simulated, Simulated), DomainError> {
        let (candidate, groups, own_ways, may_sign_in, described) = match &case.person {
            CasePerson::User(user) => {
                let person = match self.ports.identity.get(tenant, *user).await {
                    Ok(person) => person,
                    Err(error) if error.kind() == ErrorKind::NotFound => {
                        return Err(simulation_invalid("the tenant has no such user"));
                    }
                    Err(error) => return Err(error),
                };
                let own = own_address(&person);
                let client_address = case.context.address.clone();
                let question = RoutingQuestion {
                    address: own.as_deref(),
                    application: case.context.application,
                    client_address: client_address.as_deref(),
                };
                let own_ways = own_ways_allowed(&self.routing, tenant, question).await?;
                let groups = self.groups_of(tenant, *user).await?;
                (Some(*user), groups, own_ways, person.may_sign_in(), None)
            }
            CasePerson::Described { means, groups } => (
                None,
                groups.iter().copied().collect(),
                true,
                true,
                Some(Described {
                    means: means.iter().cloned().collect(),
                    enrollable: true,
                }),
            ),
        };
        let live = self.engine.live_means(tenant);
        let means: &dyn Means = match &described {
            Some(described) => described,
            None => &live,
        };
        let carried = case.context.step_up.then(|| {
            if case.context.max_age == Some(0) {
                Vec::new()
            } else {
                case.context.carried.clone()
            }
        });
        let mut outcomes = Vec::new();
        for flow in flows {
            let mut simulated = self
                .engine
                .simulate(
                    tenant,
                    Simulation {
                        flow,
                        means,
                        facts: SignInFacts {
                            application: case.context.application,
                            address,
                            step_up: case.context.step_up,
                            signals: case.context.signals,
                            groups: Some(groups.clone()),
                        },
                        candidate,
                        carried: carried.clone(),
                        alternative: case.context.alternative.clone(),
                        demanded,
                        own_ways,
                    },
                )
                .await?;
            if !may_sign_in {
                simulated.outcome = Err(CannotComplete::MayNotSignIn);
            }
            outcomes.push(simulated);
        }
        let in_force = outcomes.pop().unwrap_or_else(unreachable_simulation);
        let version = outcomes.pop().unwrap_or_else(unreachable_simulation);
        Ok((version, in_force))
    }

    /// Checks a version for running it: every rule, and for a publication
    /// the administrators.
    async fn checked(
        &self,
        tenant: &TenantContext,
        number: u32,
        document: &FlowDocument,
        caller: Caller,
        administrators: bool,
    ) -> Result<Result<usize, Refusal>, DomainError> {
        let (problems, could, could_not) = self.problems(tenant, number, document).await?;
        let errors: Vec<Problem> = problems.into_iter().filter(Problem::is_error).collect();
        if !errors.is_empty() {
            return Ok(Err(Refusal::Invalid(errors)));
        }
        if administrators {
            let publisher_could = match caller.actor {
                Actor::User(user) if could.contains(&user) => true,
                Actor::User(user) if could_not.contains(&user) => false,
                // Past the 500 administrators read: asked on their own.
                Actor::User(user) => {
                    let flow = document.to_flow(number);
                    let demanded = self.policy(tenant, true).await?;
                    self.could_sign_in(tenant, &flow, user, demanded).await?
                }
                _ => true,
            };
            if could.is_empty() || !publisher_could {
                return Ok(Err(Refusal::LockedOut(could_not)));
            }
        }
        Ok(Ok(could_not.len()))
    }

    /// Puts a version in force, after every check: its rules, the digest
    /// read, and that an administrator, the person publishing among them,
    /// could sign in under it.
    ///
    /// # Errors
    ///
    /// `NotFound`, `Conflict` with `authentication.flow_version_changed`
    /// for a draft changed since `digest` was read, or with
    /// `authentication.flow_changed` when the flow changed meanwhile;
    /// another error if storage fails. A refusal of the checks is the
    /// inner `Err`.
    pub async fn publish(
        &self,
        tenant: &TenantContext,
        number: u32,
        digest: &str,
        caller: Caller,
    ) -> Result<Result<FlowRead, Refusal>, DomainError> {
        let read = self.version(tenant, number).await?;
        let snapshot = read.version.snapshot().clone();
        if hex(&snapshot.digest) != digest.to_ascii_lowercase() {
            return Err(version_changed());
        }
        let locked_out = match self
            .checked(tenant, number, &snapshot.document, caller, true)
            .await?
        {
            Ok(locked_out) => locked_out,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.put_in_force(
            tenant,
            FlowRef::Version(number),
            Some(snapshot.digest),
            false,
            locked_out,
            caller,
        )
        .await
        .map(Ok)
    }

    /// Puts back what was in force before the latest publication, or
    /// `target`: a version that was in force once, or the built-in flow,
    /// which is always allowed and checked by nothing.
    ///
    /// # Errors
    ///
    /// `Conflict` with `authentication.flow_nothing_to_roll_back` when
    /// nothing was in force before, or `target` never was; otherwise as
    /// [`Self::publish`].
    pub async fn rollback(
        &self,
        tenant: &TenantContext,
        target: Option<FlowRef>,
        caller: Caller,
    ) -> Result<Result<FlowRead, Refusal>, DomainError> {
        let nothing = || {
            DomainError::conflict(
                "authentication.flow_nothing_to_roll_back",
                "nothing was in force before, or that version never was",
            )
        };
        let (target, in_force) = {
            let mut uow = self.ports.units_of_work.begin(tenant).await?;
            let flow = self.flow_row(uow.as_mut()).await?;
            let target = match target {
                Some(target) => target,
                None => {
                    self.latest_publication(uow.as_mut())
                        .await?
                        .ok_or_else(nothing)?
                        .previous_version
                }
            };
            if let FlowRef::Version(number) = target {
                let was_in_force = self
                    .ports
                    .flows
                    .publications(uow.as_mut(), None, u32::MAX)
                    .await?
                    .iter()
                    .any(|publication| publication.version == FlowRef::Version(number));
                if !was_in_force {
                    return Err(nothing());
                }
            }
            (target, flow.in_force())
        };
        if target == in_force {
            return Err(nothing());
        }
        let (digest, locked_out) = match target {
            FlowRef::BuiltIn => (None, 0),
            FlowRef::Version(number) => {
                let snapshot = self
                    .version(tenant, number)
                    .await?
                    .version
                    .snapshot()
                    .clone();
                match self
                    .checked(tenant, number, &snapshot.document, caller, true)
                    .await?
                {
                    Ok(locked_out) => (Some(snapshot.digest), locked_out),
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
        };
        self.put_in_force(tenant, target, digest, true, locked_out, caller)
            .await
            .map(Ok)
    }

    async fn put_in_force(
        &self,
        tenant: &TenantContext,
        target: FlowRef,
        digest: Option<[u8; 32]>,
        rollback: bool,
        locked_out: usize,
        caller: Caller,
    ) -> Result<FlowRead, DomainError> {
        let now = self.now();
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let mut flow = self.flow_row(uow.as_mut()).await?;
        if let FlowRef::Version(number) = target {
            let mut version = self
                .ports
                .flows
                .version(uow.as_mut(), number)
                .await?
                .ok_or_else(version_not_found)?;
            if Some(version.snapshot().digest) != digest {
                return Err(version_changed());
            }
            if !version.is_final() {
                version.make_final(now);
                self.ports
                    .flows
                    .update_version(uow.as_mut(), &version)
                    .await?;
            }
            if let Some(run) = flow.running(now).filter(|run| run.version == number) {
                self.end_run(uow.as_mut(), &mut flow, run, RunEnd::Published, caller)?;
            }
        }
        let previous = flow.in_force();
        let sequence = self
            .latest_publication(uow.as_mut())
            .await?
            .map_or(1, |latest| latest.sequence + 1);
        let publication = Publication {
            sequence,
            version: target,
            previous_version: previous,
            rollback,
            published_by: user_of(caller.actor),
            published_at: now,
        };
        self.ports
            .flows
            .insert_publication(uow.as_mut(), &publication)
            .await?;
        flow.in_force = target.number();
        flow.changed_at = now;
        self.ports.flows.save_flow(uow.as_mut(), &flow).await?;
        self.record(
            uow.as_mut(),
            caller,
            &AuthenticationEvent::FlowPublished {
                published: target,
                digest: digest.map(|digest| hex(&digest)),
                previous,
                rollback,
                locked_out,
            },
        )?;
        uow.commit().await?;
        self.read(tenant).await
    }

    /// Ends a run in the caller's unit of work, keeping when it ended.
    fn end_run(
        &self,
        uow: &mut dyn UnitOfWork,
        flow: &mut TenantFlowSnapshot,
        mut run: ReportOnlyRun,
        because: RunEnd,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let now = self.now();
        if run.until > now {
            run.until = now;
        }
        run.ended = Some(because);
        flow.report_only = Some(run);
        flow.changed_at = now;
        self.record(
            uow,
            caller,
            &AuthenticationEvent::FlowReportOnlyEnded {
                flow_version: run.version,
                records: run.records,
                because: because.as_str().to_owned(),
            },
        )
    }

    /// Ends, in the caller's unit of work, a run whose days are over or
    /// whose records are full, once.
    fn settle_run(
        &self,
        uow: &mut dyn UnitOfWork,
        flow: &mut TenantFlowSnapshot,
    ) -> Result<bool, DomainError> {
        let now = self.now();
        match flow.report_only {
            Some(run) if run.ended.is_none() && !run.is_running(now) => {
                let because = run.ended_because();
                self.end_run(uow, flow, run, because, Caller::system())?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Puts a version in report-only for `days`, 1 to 30, 7 when not
    /// given. The version becomes final.
    ///
    /// # Errors
    ///
    /// `NotFound`, `Conflict` with `authentication.flow_report_only_
    /// running` while a run is, `Invalid` for days out of bounds; a
    /// version with errors is the inner `Err`.
    pub async fn start_report_only(
        &self,
        tenant: &TenantContext,
        number: u32,
        days: Option<u32>,
        caller: Caller,
    ) -> Result<Result<FlowRead, Refusal>, DomainError> {
        let days = days.unwrap_or(REPORT_ONLY_DAYS.2);
        if days < REPORT_ONLY_DAYS.0 || days > REPORT_ONLY_DAYS.1 {
            return Err(DomainError::invalid(
                "request.body_invalid",
                "report-only runs 1 to 30 days",
            ));
        }
        let snapshot = self
            .version(tenant, number)
            .await?
            .version
            .snapshot()
            .clone();
        if let Err(refusal) = self
            .checked(tenant, number, &snapshot.document, caller, false)
            .await?
        {
            return Ok(Err(refusal));
        }
        let now = self.now();
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let mut flow = self.flow_row(uow.as_mut()).await?;
        if flow.running(now).is_some() {
            return Err(report_only_running());
        }
        self.settle_run(uow.as_mut(), &mut flow)?;
        let mut version = self
            .ports
            .flows
            .version(uow.as_mut(), number)
            .await?
            .ok_or_else(version_not_found)?;
        if !version.is_final() {
            version.make_final(now);
            self.ports
                .flows
                .update_version(uow.as_mut(), &version)
                .await?;
        }
        let until = now + Duration::days(i64::from(days));
        flow.report_only = Some(ReportOnlyRun {
            version: number,
            started_at: now,
            until,
            records: 0,
            ended: None,
        });
        flow.changed_at = now;
        self.ports.flows.save_flow(uow.as_mut(), &flow).await?;
        self.record(
            uow.as_mut(),
            caller,
            &AuthenticationEvent::FlowReportOnlyStarted {
                flow_version: number,
                digest: hex(&version.snapshot().digest),
                until,
            },
        )?;
        uow.commit().await?;
        self.read(tenant).await.map(Ok)
    }

    /// Ends report-only.
    ///
    /// # Errors
    ///
    /// `Conflict` with `authentication.flow_report_only_not_running` when
    /// none runs; another error if storage fails.
    pub async fn stop_report_only(
        &self,
        tenant: &TenantContext,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let mut flow = self.flow_row(uow.as_mut()).await?;
        let Some(run) = flow.running(self.now()) else {
            return Err(report_only_not_running());
        };
        self.end_run(uow.as_mut(), &mut flow, run, RunEnd::Stopped, caller)?;
        self.ports.flows.save_flow(uow.as_mut(), &flow).await?;
        uow.commit().await
    }

    /// The records of the run in report-only, or of the latest run while
    /// they are kept, with the summary of the whole run.
    ///
    /// # Errors
    ///
    /// `Invalid` with `request.cursor_invalid`; another error if storage
    /// fails.
    pub async fn results(
        &self,
        tenant: &TenantContext,
        filter: ResultsFilter,
        page: &PageRequest,
    ) -> Result<Results, DomainError> {
        let now = self.now();
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let flow = self.flow_row(uow.as_mut()).await?;
        let run = flow
            .report_only
            .filter(|run| run.is_running(now) || run.until + RECORDS_KEPT > now);
        let Some(run) = run else {
            return Ok(Results {
                run: None,
                in_force: flow.in_force(),
                summary: Comparison::ALL.into_iter().map(|one| (one, 0)).collect(),
                page: Page {
                    items: Vec::new(),
                    next_cursor: None,
                },
            });
        };
        let key = (run.version, run.started_at);
        let counted = self.ports.reports.summary(uow.as_mut(), key).await?;
        let summary = Comparison::ALL
            .into_iter()
            .map(|one| {
                let count = counted
                    .iter()
                    .find(|(comparison, _)| *comparison == one)
                    .map_or(0, |(_, count)| *count);
                (one, count)
            })
            .collect();
        let records = self
            .ports
            .reports
            .page(
                uow.as_mut(),
                &RecordFilter {
                    run: key,
                    comparison: filter.comparison,
                    application: filter.application,
                },
                page,
            )
            .await?;
        Ok(Results {
            run: Some(run),
            in_force: flow.in_force(),
            summary,
            page: records,
        })
    }

    /// Records what the version in report-only would have asked of the
    /// person of a sign-in that just ended, beside what was asked: within
    /// [`RECORD_BUDGET`], in a unit of work of its own, never changing the
    /// sign-in. A failure, or an evaluation that takes longer, is counted
    /// and logged without anything about the person, and nothing is
    /// recorded.
    pub async fn record_sign_in(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
        demanded: Assurance,
        ended: Ended,
    ) {
        let work = Box::pin(self.record_in_time(tenant, transaction, demanded, ended));
        let Some(budget) = &self.budget else {
            let _ = work.await;
            return;
        };
        let reason = match budget.within(RECORD_BUDGET, work).await {
            Some(Ok(())) => return,
            Some(Err(error)) => error.code().to_owned(),
            None => "timed_out".to_owned(),
        };
        budget.skipped(&reason);
    }

    async fn record_in_time(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
        demanded: Assurance,
        ended: Ended,
    ) -> Result<(), DomainError> {
        let now = self.now();
        let run = {
            let mut uow = self.ports.units_of_work.begin(tenant).await?;
            let mut flow = self.flow_row(uow.as_mut()).await?;
            if self.settle_run(uow.as_mut(), &mut flow)? {
                self.ports.flows.save_flow(uow.as_mut(), &flow).await?;
                uow.commit().await?;
                return Ok(());
            }
            match flow.running(now) {
                Some(run) => (run, transaction_version(transaction)),
                None => return Ok(()),
            }
        };
        let ((run, in_force), Some(user)) = (run, transaction.candidate()) else {
            return Ok(());
        };
        let version = self
            .flow_named(tenant, crate::domain::flow::TENANT, run.version)
            .await?;
        let in_force_flow = self
            .flow_named(
                tenant,
                &transaction.snapshot().flow_name,
                transaction.snapshot().flow_version,
            )
            .await?;
        let state = transaction.snapshot();
        let groups = self.groups_of(tenant, user).await?;
        let means = self.engine.live_means(tenant);
        let alternative = in_force_flow
            .alternatives
            .iter()
            .find(|alternative| state.satisfied_methods.contains(&alternative.authenticator))
            .map(|alternative| alternative.authenticator.clone());
        let simulated = self
            .engine
            .simulate(
                tenant,
                Simulation {
                    flow: &version,
                    means: &means,
                    facts: SignInFacts {
                        application: state.application,
                        address: state
                            .client
                            .address
                            .as_deref()
                            .and_then(|address| address.parse().ok()),
                        step_up: state.raised_session.is_some(),
                        signals: state.signals.unwrap_or_default(),
                        groups: Some(groups),
                    },
                    candidate: Some(user),
                    carried: state
                        .raised_session
                        .is_some()
                        .then(|| state.carried_methods.clone()),
                    alternative,
                    demanded,
                    own_ways: true,
                },
            )
            .await?;
        let would_complete = simulated.outcome.is_ok();
        let would_ask = simulated.asked.clone();
        let asked = state.satisfied_methods.clone();
        let record = FlowReportRecord {
            id: Uuid::now_v7(),
            report_only_version: run.version,
            report_only_started_at: run.started_at,
            in_force_version: in_force,
            transaction_id: transaction.id().as_uuid(),
            user_id: user,
            application_id: state.application,
            step_up: state.raised_session.is_some(),
            ended,
            comparison: Comparison::of(&asked, &would_ask, would_complete),
            asked,
            would_ask,
            would_complete,
            recorded_at: now,
        };
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let Some(count) = self
            .ports
            .flows
            .count_record(uow.as_mut(), run.version, run.started_at)
            .await?
        else {
            return Ok(());
        };
        if count > MOST_RECORDS {
            return Ok(());
        }
        self.ports.reports.insert(uow.as_mut(), &record).await?;
        if count == MOST_RECORDS {
            let mut flow = self.flow_row(uow.as_mut()).await?;
            if let Some(full) = flow.report_only {
                self.end_run(
                    uow.as_mut(),
                    &mut flow,
                    full,
                    RunEnd::Full,
                    Caller::system(),
                )?;
                self.ports.flows.save_flow(uow.as_mut(), &flow).await?;
            }
        }
        uow.commit().await
    }
}

/// The version a sign-in ran on; `None` for the built-in flow.
fn transaction_version(transaction: &AuthTransaction) -> Option<u32> {
    let state = transaction.snapshot();
    (state.flow_name == crate::domain::flow::TENANT).then_some(state.flow_version)
}

fn unreachable_simulation() -> Simulated {
    Simulated {
        steps: Vec::new(),
        alternatives: Vec::new(),
        asked: Vec::new(),
        outcome: Err(CannotComplete::AssuranceNotReachable),
    }
}

/// A cursor that is a number: of a version or a publication.
fn number_cursor(cursor: Option<&Cursor>) -> Result<Option<u32>, DomainError> {
    cursor
        .map(|cursor| {
            cursor.as_str().parse::<u32>().map_err(|_| {
                DomainError::invalid("request.cursor_invalid", "this cursor is not one of ours")
            })
        })
        .transpose()
}

/// Cuts a page of `limit` from what was read with one more, and answers
/// the cursor of the next page when there is one.
fn paged<T>(items: &mut Vec<T>, limit: u32, number: impl Fn(&T) -> u32) -> Option<Cursor> {
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    if items.len() <= limit {
        return None;
    }
    items.truncate(limit);
    items
        .last()
        .map(|last| Cursor::new(number(last).to_string()))
}

#[cfg(test)]
mod tests {
    use super::Described;
    use crate::domain::engine::Means as _;
    use crate::domain::flow::AuthFlow;
    use crate::domain::transaction::AuthTransaction;
    use hodor_kernel::Timestamp;
    use hodor_session::api::ClientInfo;

    #[tokio::test]
    async fn a_described_person_signs_in_by_text_message_only_with_a_phone_number() {
        let transaction = AuthTransaction::start(
            &AuthFlow::built_in(),
            ClientInfo::default(),
            [7; 32],
            Timestamp::UNIX_EPOCH,
        );
        let with = |means: &[&str]| Described {
            means: means.iter().map(|one| (*one).to_owned()).collect(),
            enrollable: true,
        };
        for (means, expected) in [(&["password"][..], false), (&["text_message"][..], true)] {
            for kind in ["text_message", "text_message_code"] {
                assert_eq!(
                    with(means)
                        .has_means(kind, &transaction)
                        .await
                        .expect("means"),
                    expected,
                    "{kind} with {means:?}"
                );
            }
        }
        assert!(
            with(&["hotp"])
                .has_means("hotp", &transaction)
                .await
                .expect("means")
        );
    }
}
