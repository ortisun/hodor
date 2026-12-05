//! In-memory stores, stand-in engines and attribute sources, and the
//! contracts every store passes.

use crate::api::{
    AccessEntry, AccessEntryFilter, AccessEntryId, AccessListStore, Action, ApplicationReference,
    AssignmentScope, Attributes, AuthorizationEngine, BindingSettings, CompiledCondition,
    Condition, ConditionInput, ConditionLanguage, EngineAnswer, EngineBinding, EngineBindingStore,
    EngineCapabilities, EngineId, EvaluationInput, Namespace, NativeRoleStore,
    PermissionDefinition, PermissionName, PolicySelection, PolicySimulator, Role, RoleAssignment,
    RoleAssignmentStore, RoleContents, RoleDefinition, RoleHolder, RoleKey, RoleName,
    SimulationAnswer, Subject, SubjectAttributeSource, SubjectKind,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::{
    DomainError, TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory, UserId,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// When each user of each tenant was given each role.
type AssignedAt = BTreeMap<(TenantId, UserId, Role), Timestamp>;

/// Role assignments kept in memory.
#[derive(Debug, Clone, Default)]
pub struct InMemoryRoleAssignments {
    rows: Arc<Mutex<AssignedAt>>,
}

impl InMemoryRoleAssignments {
    fn rows(&self) -> std::sync::MutexGuard<'_, AssignedAt> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait::async_trait]
impl RoleAssignmentStore for InMemoryRoleAssignments {
    async fn assign(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
        role: Role,
        now: Timestamp,
    ) -> Result<bool, DomainError> {
        let mut rows = self.rows();
        let key = (uow.tenant().tenant_id(), user_id, role);
        if rows.contains_key(&key) {
            return Ok(false);
        }
        rows.insert(key, now);
        Ok(true)
    }

    async fn revoke(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
        role: Role,
    ) -> Result<bool, DomainError> {
        Ok(self
            .rows()
            .remove(&(uow.tenant().tenant_id(), user_id, role))
            .is_some())
    }

    async fn roles_of(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Vec<Role>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .rows()
            .keys()
            .filter(|(owner, user, _)| *owner == tenant && *user == user_id)
            .map(|(_, _, role)| *role)
            .collect())
    }

    async fn holders(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<RoleHolder>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut holders: BTreeMap<UserId, RoleHolder> = BTreeMap::new();
        for ((owner, user_id, role), at) in self.rows().iter() {
            if *owner != tenant {
                continue;
            }
            let holder = holders.entry(*user_id).or_insert_with(|| RoleHolder {
                user_id: *user_id,
                roles: Vec::new(),
                since: *at,
            });
            holder.roles.push(*role);
            holder.since = holder.since.min(*at);
        }
        let mut found: Vec<RoleHolder> = holders.into_values().collect();
        found.sort_by_key(|holder| (holder.since, holder.user_id));
        Ok(found)
    }
}

/// The ports under test.
#[derive(Clone)]
pub struct Ports<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub assignments: &'a dyn RoleAssignmentStore,
}

impl std::fmt::Debug for Ports<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ports").finish_non_exhaustive()
    }
}

async fn assign(ports: &Ports<'_>, tenant: &TenantContext, user: UserId, role: Role) -> bool {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    let changed = ports
        .assignments
        .assign(uow.as_mut(), user, role, Timestamp::UNIX_EPOCH)
        .await
        .expect("assign");
    uow.commit().await.expect("commit");
    changed
}

async fn revoke(ports: &Ports<'_>, tenant: &TenantContext, user: UserId, role: Role) -> bool {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    let changed = ports
        .assignments
        .revoke(uow.as_mut(), user, role)
        .await
        .expect("revoke");
    uow.commit().await.expect("commit");
    changed
}

async fn roles(ports: &Ports<'_>, tenant: &TenantContext, user: UserId) -> Vec<Role> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .assignments
        .roles_of(uow.as_mut(), user)
        .await
        .expect("roles")
}

/// Runs every rule a role assignment store must obey. Each run uses
/// tenants of its own, so runs can share one database.
///
/// # Panics
///
/// Panics if the implementation breaks a rule.
pub async fn run_contract(ports: Ports<'_>) {
    use Role::{TenantAdministrator, TenantAuditor};
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let (ana, bia) = (UserId::generate(), UserId::generate());

    // Nobody holds a role to begin with.
    assert!(roles(&ports, &tenant, ana).await.is_empty());

    // Assigning says whether anything changed, and is safe to repeat.
    assert!(assign(&ports, &tenant, ana, TenantAuditor).await);
    assert!(!assign(&ports, &tenant, ana, TenantAuditor).await);
    assert!(assign(&ports, &tenant, ana, TenantAdministrator).await);
    assert_eq!(
        roles(&ports, &tenant, ana).await,
        [TenantAdministrator, TenantAuditor]
    );

    // A role belongs to one user in one tenant.
    assert!(roles(&ports, &tenant, bia).await.is_empty());
    assert!(roles(&ports, &elsewhere, ana).await.is_empty());
    assert!(assign(&ports, &elsewhere, ana, TenantAuditor).await);
    assert!(!revoke(&ports, &elsewhere, ana, TenantAdministrator).await);

    // Revoking says whether anything changed, and is safe to repeat.
    assert!(revoke(&ports, &tenant, ana, TenantAdministrator).await);
    assert!(!revoke(&ports, &tenant, ana, TenantAdministrator).await);
    assert_eq!(roles(&ports, &tenant, ana).await, [TenantAuditor]);
    assert_eq!(roles(&ports, &elsewhere, ana).await, [TenantAuditor]);

    holders_are_listed_with_their_roles_the_earliest_first(&ports).await;
}

async fn holders(ports: &Ports<'_>, tenant: &TenantContext) -> Vec<RoleHolder> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .assignments
        .holders(uow.as_mut())
        .await
        .expect("holders")
}

async fn assign_at(
    ports: &Ports<'_>,
    tenant: &TenantContext,
    user: UserId,
    role: Role,
    at: Timestamp,
) {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .assignments
        .assign(uow.as_mut(), user, role, at)
        .await
        .expect("assign");
    uow.commit().await.expect("commit");
}

async fn holders_are_listed_with_their_roles_the_earliest_first(ports: &Ports<'_>) {
    use Role::{CertificateSigner, TenantAdministrator, TenantAuditor};
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    assert!(holders(ports, &tenant).await.is_empty());
    let (ana, bia, caio) = (UserId::generate(), UserId::generate(), UserId::generate());
    let at = |hours: i64| Timestamp::UNIX_EPOCH + time::Duration::hours(hours);
    assign_at(ports, &tenant, bia, TenantAuditor, at(3)).await;
    assign_at(ports, &tenant, ana, TenantAdministrator, at(2)).await;
    assign_at(ports, &tenant, bia, CertificateSigner, at(1)).await;
    assign_at(ports, &elsewhere, caio, TenantAdministrator, at(0)).await;

    assert_eq!(
        holders(ports, &tenant).await,
        [
            RoleHolder {
                user_id: bia,
                roles: vec![TenantAuditor, CertificateSigner],
                since: at(1),
            },
            RoleHolder {
                user_id: ana,
                roles: vec![TenantAdministrator],
                since: at(2),
            },
        ]
    );
    assert_eq!(
        holders(ports, &elsewhere)
            .await
            .iter()
            .map(|holder| holder.user_id)
            .collect::<Vec<_>>(),
        [caio],
        "a tenant's holders stay in their tenant"
    );
}

/// Bindings kept in memory.
#[derive(Debug, Clone, Default)]
pub struct InMemoryEngineBindings {
    rows: Arc<Mutex<BTreeMap<(TenantId, Namespace), EngineBinding>>>,
    failing: Arc<Mutex<bool>>,
}

impl InMemoryEngineBindings {
    fn rows(&self) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, Namespace), EngineBinding>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Makes every later call fail, as storage that is down would.
    pub fn fail(&self, failing: bool) {
        *self.failing.lock().unwrap_or_else(|e| e.into_inner()) = failing;
    }

    fn check(&self) -> Result<(), DomainError> {
        if *self.failing.lock().unwrap_or_else(|e| e.into_inner()) {
            Err(DomainError::internal(
                "test.storage_down",
                "storage is down",
            ))
        } else {
            Ok(())
        }
    }
}

#[async_trait::async_trait]
impl EngineBindingStore for InMemoryEngineBindings {
    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        binding: &EngineBinding,
    ) -> Result<(), DomainError> {
        self.check()?;
        let key = (uow.tenant().tenant_id(), binding.namespace().clone());
        self.rows().insert(key, binding.clone());
        Ok(())
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        namespace: &Namespace,
    ) -> Result<Option<EngineBinding>, DomainError> {
        self.check()?;
        let key = (uow.tenant().tenant_id(), namespace.clone());
        Ok(self.rows().get(&key).cloned())
    }

    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<EngineBinding>, DomainError> {
        self.check()?;
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .rows()
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, binding)| binding.clone())
            .collect())
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        namespace: &Namespace,
    ) -> Result<bool, DomainError> {
        self.check()?;
        let key = (uow.tenant().tenant_id(), namespace.clone());
        Ok(self.rows().remove(&key).is_some())
    }
}

/// Attributes of subjects set by a test, per tenant.
#[derive(Debug, Clone, Default)]
pub struct StaticSubjectAttributes {
    known: Arc<Mutex<BTreeMap<(TenantId, Subject), Attributes>>>,
    failing: Arc<Mutex<bool>>,
}

impl StaticSubjectAttributes {
    /// Says what is known about a subject in a tenant.
    pub fn set(&self, tenant: &TenantContext, subject: &Subject, attributes: Attributes) {
        self.known
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((tenant.tenant_id(), subject.clone()), attributes);
    }

    /// Makes every later call fail.
    pub fn fail(&self, failing: bool) {
        *self.failing.lock().unwrap_or_else(|e| e.into_inner()) = failing;
    }
}

#[async_trait::async_trait]
impl SubjectAttributeSource for StaticSubjectAttributes {
    async fn attributes_of(
        &self,
        tenant: &TenantContext,
        subject: &Subject,
    ) -> Result<Attributes, DomainError> {
        if *self.failing.lock().unwrap_or_else(|e| e.into_inner()) {
            return Err(DomainError::internal(
                "test.source_down",
                "the source is down",
            ));
        }
        Ok(self
            .known
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(tenant.tenant_id(), subject.clone()))
            .cloned()
            .unwrap_or_default())
    }
}

/// How long a slow engine takes, on which clock.
type Slowness = Option<(Arc<FixedClock>, Duration)>;

type Script =
    dyn Fn(&TenantContext, &EvaluationInput) -> Result<EngineAnswer, DomainError> + Send + Sync;

/// An engine whose answers a test writes, and which remembers what it was
/// given.
#[derive(Clone)]
pub struct ScriptedEngine {
    id: EngineId,
    script: Arc<Script>,
    seen: Arc<Mutex<Vec<(TenantId, EvaluationInput)>>>,
    batches: Arc<Mutex<Vec<usize>>>,
    slowness: Arc<Mutex<Slowness>>,
    answers_short: Arc<Mutex<bool>>,
}

impl std::fmt::Debug for ScriptedEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptedEngine")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl ScriptedEngine {
    /// An engine called `id` that answers with `script`.
    ///
    /// # Panics
    ///
    /// Panics if `id` is not an engine name.
    pub fn new(
        id: &str,
        script: impl Fn(&TenantContext, &EvaluationInput) -> Result<EngineAnswer, DomainError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            id: EngineId::parse(id).expect("an engine name"),
            script: Arc::new(script),
            seen: Arc::default(),
            batches: Arc::default(),
            slowness: Arc::default(),
            answers_short: Arc::default(),
        }
    }

    /// Makes every call move `clock` forward by `by`, as a slow engine
    /// would take that long.
    pub fn take(&self, clock: Arc<FixedClock>, by: Duration) {
        *self.slowness.lock().unwrap_or_else(|e| e.into_inner()) = Some((clock, by));
    }

    /// Makes a batch answer one answer fewer than it was asked.
    pub fn answer_short(&self, short: bool) {
        *self.answers_short.lock().unwrap_or_else(|e| e.into_inner()) = short;
    }

    /// Everything it was asked to decide, in order, with the tenant.
    #[must_use]
    pub fn seen(&self) -> Vec<(TenantId, EvaluationInput)> {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The size of every batch it was sent.
    #[must_use]
    pub fn batches(&self) -> Vec<usize> {
        self.batches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn answer(
        &self,
        tenant: &TenantContext,
        input: &EvaluationInput,
    ) -> Result<EngineAnswer, DomainError> {
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((tenant.tenant_id(), input.clone()));
        (self.script)(tenant, input)
    }

    fn wait(&self) {
        let slowness = self
            .slowness
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some((clock, by)) = slowness {
            clock.advance(time::Duration::try_from(by).unwrap_or(time::Duration::ZERO));
        }
    }
}

#[async_trait::async_trait]
impl AuthorizationEngine for ScriptedEngine {
    fn id(&self) -> EngineId {
        self.id.clone()
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            simulation: true,
            explanation: true,
        }
    }

    async fn evaluate(
        &self,
        tenant: &TenantContext,
        input: &EvaluationInput,
    ) -> Result<EngineAnswer, DomainError> {
        self.wait();
        self.answer(tenant, input)
    }

    async fn evaluate_batch(
        &self,
        tenant: &TenantContext,
        inputs: &[EvaluationInput],
    ) -> Vec<Result<EngineAnswer, DomainError>> {
        self.batches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(inputs.len());
        self.wait();
        let mut answers: Vec<_> = inputs
            .iter()
            .map(|input| self.answer(tenant, input))
            .collect();
        if *self.answers_short.lock().unwrap_or_else(|e| e.into_inner()) {
            answers.pop();
        }
        answers
    }
}

#[async_trait::async_trait]
impl PolicySimulator for ScriptedEngine {
    async fn simulate(
        &self,
        tenant: &TenantContext,
        input: &EvaluationInput,
        against: &PolicySelection,
    ) -> Result<SimulationAnswer, DomainError> {
        let answer = self.answer(tenant, input)?;
        Ok(SimulationAnswer {
            answer,
            trace: vec![format!("simulated against {against:?}")],
        })
    }
}

/// The ports under test.
#[derive(Clone)]
pub struct BindingPorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub bindings: &'a dyn EngineBindingStore,
}

impl std::fmt::Debug for BindingPorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BindingPorts").finish_non_exhaustive()
    }
}

async fn put_binding(ports: &BindingPorts<'_>, tenant: &TenantContext, binding: &EngineBinding) {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .bindings
        .put(uow.as_mut(), binding)
        .await
        .expect("put");
    uow.commit().await.expect("commit");
}

async fn find_binding(
    ports: &BindingPorts<'_>,
    tenant: &TenantContext,
    namespace: &Namespace,
) -> Option<EngineBinding> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .bindings
        .find(uow.as_mut(), namespace)
        .await
        .expect("find")
}

async fn list_bindings(ports: &BindingPorts<'_>, tenant: &TenantContext) -> Vec<EngineBinding> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports.bindings.list(uow.as_mut()).await.expect("list")
}

async fn remove_binding(
    ports: &BindingPorts<'_>,
    tenant: &TenantContext,
    namespace: &Namespace,
) -> bool {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    let removed = ports
        .bindings
        .remove(uow.as_mut(), namespace)
        .await
        .expect("remove");
    uow.commit().await.expect("commit");
    removed
}

/// Runs every rule a binding store must obey. Each run uses tenants of its
/// own, so runs can share one database.
///
/// # Panics
///
/// Panics if the implementation breaks a rule.
pub async fn run_binding_contract(ports: BindingPorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let documents = Namespace::parse("https://documents.example.com").expect("namespace");
    let billing = Namespace::parse("urn:example:billing").expect("namespace");
    // Times with whole microseconds, as storage keeps them.
    let created = Timestamp::UNIX_EPOCH + time::Duration::days(20_000);
    let changed = created + time::Duration::minutes(5);

    // Nothing is bound to begin with.
    assert_eq!(find_binding(&ports, &tenant, &documents).await, None);
    assert!(list_bindings(&ports, &tenant).await.is_empty());

    // Every setting is kept as it was given.
    let mut settings = BindingSettings::new(
        documents.clone(),
        EngineId::parse("open_policy_agent").expect("engine"),
    );
    settings.time_limit = Duration::from_millis(750);
    settings.trust_asserted = true;
    settings
        .fail_open_actions
        .extend(["read", "list"].map(|name| Action::parse(name).expect("action")));
    let binding = EngineBinding::new(settings, created).expect("binding");
    put_binding(&ports, &tenant, &binding).await;
    assert_eq!(
        find_binding(&ports, &tenant, &documents).await.as_ref(),
        Some(&binding)
    );

    // A sensitive binding with the defaults.
    let mut sensitive = BindingSettings::new(billing.clone(), EngineId::native());
    sensitive.sensitive = true;
    let sensitive = EngineBinding::new(sensitive, created).expect("binding");
    put_binding(&ports, &tenant, &sensitive).await;
    assert_eq!(
        find_binding(&ports, &tenant, &billing).await.as_ref(),
        Some(&sensitive)
    );

    // The list is ordered by namespace.
    let listed = list_bindings(&ports, &tenant).await;
    let namespaces: Vec<&str> = listed.iter().map(|b| b.namespace().as_str()).collect();
    assert_eq!(
        namespaces,
        ["https://documents.example.com", "urn:example:billing"]
    );

    // Putting again replaces the binding of the same namespace.
    let mut slower = binding.settings().clone();
    slower.time_limit = Duration::from_millis(1500);
    slower.fail_open_actions.clear();
    let slower = binding.changed(slower, changed).expect("changed");
    put_binding(&ports, &tenant, &slower).await;
    assert_eq!(
        find_binding(&ports, &tenant, &documents).await.as_ref(),
        Some(&slower)
    );
    assert_eq!(list_bindings(&ports, &tenant).await.len(), 2);

    // A binding belongs to its tenant.
    assert_eq!(find_binding(&ports, &elsewhere, &documents).await, None);
    assert!(list_bindings(&ports, &elsewhere).await.is_empty());
    assert!(!remove_binding(&ports, &elsewhere, &documents).await);
    let theirs = EngineBinding::new(
        BindingSettings::new(documents.clone(), EngineId::native()),
        created,
    )
    .expect("binding");
    put_binding(&ports, &elsewhere, &theirs).await;
    assert_eq!(
        find_binding(&ports, &tenant, &documents).await.as_ref(),
        Some(&slower)
    );

    // Removing says whether there was one, and is safe to repeat.
    assert!(remove_binding(&ports, &tenant, &documents).await);
    assert!(!remove_binding(&ports, &tenant, &documents).await);
    assert_eq!(find_binding(&ports, &tenant, &documents).await, None);
    assert_eq!(
        find_binding(&ports, &elsewhere, &documents).await.as_ref(),
        Some(&theirs)
    );
}

#[derive(Debug, Default)]
struct NativeRows {
    revisions: BTreeMap<TenantId, u64>,
    permissions: BTreeMap<(TenantId, Namespace, PermissionName), PermissionDefinition>,
    roles: BTreeMap<(TenantId, RoleKey), RoleDefinition>,
    assignments: BTreeMap<(TenantId, Subject, RoleKey, AssignmentScope), RoleAssignment>,
    entries: BTreeMap<(TenantId, AccessEntryId), AccessEntry>,
}

/// Permissions, roles, assignments and entries of access control lists
/// kept in memory. Like the database, it refuses a role that names a
/// permission or a role that does not exist, an entry that names a
/// permission that is not declared, and the removal of a role another role
/// includes; removing a permission removes the entries that name it.
#[derive(Debug, Clone, Default)]
pub struct InMemoryNativeRoles {
    rows: Arc<Mutex<NativeRows>>,
}

impl InMemoryNativeRoles {
    fn rows(&self) -> std::sync::MutexGuard<'_, NativeRows> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn missing_reference() -> DomainError {
    DomainError::internal("database.error", "the operation could not be completed")
        .with_detail("a role names a permission or a role that does not exist")
}

#[async_trait::async_trait]
impl NativeRoleStore for InMemoryNativeRoles {
    async fn raise_revision(&self, uow: &mut dyn UnitOfWork) -> Result<u64, DomainError> {
        let mut rows = self.rows();
        let revision = rows.revisions.entry(uow.tenant().tenant_id()).or_default();
        *revision += 1;
        Ok(*revision)
    }

    async fn revision(&self, uow: &mut dyn UnitOfWork) -> Result<u64, DomainError> {
        Ok(self
            .rows()
            .revisions
            .get(&uow.tenant().tenant_id())
            .copied()
            .unwrap_or(0))
    }

    async fn put_permission(
        &self,
        uow: &mut dyn UnitOfWork,
        permission: &PermissionDefinition,
    ) -> Result<(), DomainError> {
        self.rows().permissions.insert(
            (
                uow.tenant().tenant_id(),
                permission.namespace().clone(),
                permission.name().clone(),
            ),
            permission.clone(),
        );
        Ok(())
    }

    async fn remove_permission(
        &self,
        uow: &mut dyn UnitOfWork,
        namespace: &Namespace,
        permission: &PermissionName,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.rows();
        let removed = rows
            .permissions
            .remove(&(tenant, namespace.clone(), permission.clone()))
            .is_some();
        rows.entries.retain(|(owner, _), entry| {
            !(*owner == tenant
                && entry.namespace() == namespace
                && entry.permission() == permission)
        });
        for ((owner, key), role) in &mut rows.roles {
            if *owner == tenant
                && &key.namespace == namespace
                && role.contents().permissions.contains(permission)
            {
                let mut contents = role.contents().clone();
                contents.permissions.remove(permission);
                contents.conditions.remove(permission);
                *role = RoleDefinition::restore(
                    key.clone(),
                    contents,
                    role.created_at(),
                    role.updated_at(),
                )?;
            }
        }
        Ok(removed)
    }

    async fn permissions(
        &self,
        uow: &mut dyn UnitOfWork,
        namespace: &Namespace,
    ) -> Result<Vec<PermissionDefinition>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .rows()
            .permissions
            .iter()
            .filter(|((owner, space, _), _)| *owner == tenant && space == namespace)
            .map(|(_, permission)| permission.clone())
            .collect())
    }

    async fn put_role(
        &self,
        uow: &mut dyn UnitOfWork,
        role: &RoleDefinition,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.rows();
        let key = role.key();
        let declared = role.contents().permissions.iter().all(|permission| {
            rows.permissions
                .contains_key(&(tenant, key.namespace.clone(), permission.clone()))
        });
        let included = role.contents().includes.iter().all(|included| {
            included == key || rows.roles.contains_key(&(tenant, included.clone()))
        });
        if !declared || !included {
            return Err(missing_reference());
        }
        rows.roles.insert((tenant, key.clone()), role.clone());
        Ok(())
    }

    async fn roles(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<RoleDefinition>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .rows()
            .roles
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, role)| role.clone())
            .collect())
    }

    async fn remove_role(
        &self,
        uow: &mut dyn UnitOfWork,
        key: &RoleKey,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.rows();
        let included = rows.roles.iter().any(|((owner, other), role)| {
            *owner == tenant && other != key && role.contents().includes.contains(key)
        });
        if included {
            return Err(DomainError::conflict(
                "authorization.role_in_use",
                "a role that another role includes cannot be removed",
            ));
        }
        let removed = rows.roles.remove(&(tenant, key.clone())).is_some();
        rows.assignments
            .retain(|(owner, _, role, _), _| !(*owner == tenant && role == key));
        Ok(removed)
    }

    async fn put_assignment(
        &self,
        uow: &mut dyn UnitOfWork,
        assignment: &RoleAssignment,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.rows();
        if !rows
            .roles
            .contains_key(&(tenant, assignment.role().clone()))
        {
            return Err(missing_reference());
        }
        rows.assignments.insert(
            (
                tenant,
                assignment.principal().clone(),
                assignment.role().clone(),
                assignment.scope().clone(),
            ),
            assignment.clone(),
        );
        Ok(())
    }

    async fn remove_assignment(
        &self,
        uow: &mut dyn UnitOfWork,
        principal: &Subject,
        role: &RoleKey,
        scope: &AssignmentScope,
    ) -> Result<bool, DomainError> {
        Ok(self
            .rows()
            .assignments
            .remove(&(
                uow.tenant().tenant_id(),
                principal.clone(),
                role.clone(),
                scope.clone(),
            ))
            .is_some())
    }

    async fn assignments_of(
        &self,
        uow: &mut dyn UnitOfWork,
        principal: &Subject,
    ) -> Result<Vec<RoleAssignment>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .rows()
            .assignments
            .iter()
            .filter(|((owner, held_by, _, _), _)| *owner == tenant && held_by == principal)
            .map(|(_, assignment)| assignment.clone())
            .collect())
    }
}

#[async_trait::async_trait]
impl AccessListStore for InMemoryNativeRoles {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        entry: &AccessEntry,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.rows();
        if !rows.permissions.contains_key(&(
            tenant,
            entry.namespace().clone(),
            entry.permission().clone(),
        )) {
            return Err(missing_reference());
        }
        if rows
            .entries
            .iter()
            .any(|((owner, _), kept)| *owner == tenant && kept.same_grant(entry))
        {
            return Ok(false);
        }
        rows.entries.insert((tenant, entry.id()), entry.clone());
        Ok(true)
    }

    async fn same_as(
        &self,
        uow: &mut dyn UnitOfWork,
        entry: &AccessEntry,
    ) -> Result<Option<AccessEntry>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .rows()
            .entries
            .iter()
            .find(|((owner, _), kept)| *owner == tenant && kept.same_grant(entry))
            .map(|(_, kept)| kept.clone()))
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AccessEntryId,
    ) -> Result<Option<AccessEntry>, DomainError> {
        Ok(self
            .rows()
            .entries
            .get(&(uow.tenant().tenant_id(), id))
            .cloned())
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AccessEntryId,
    ) -> Result<Option<AccessEntry>, DomainError> {
        Ok(self.rows().entries.remove(&(uow.tenant().tenant_id(), id)))
    }

    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
        filter: &AccessEntryFilter,
        page: &hodor_kernel::PageRequest,
    ) -> Result<hodor_kernel::Page<AccessEntry>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let after = page
            .cursor()
            .map(|cursor| {
                cursor.as_str().parse::<AccessEntryId>().map_err(|_| {
                    DomainError::invalid(
                        "request.query_invalid",
                        "the cursor is not one of this list",
                    )
                })
            })
            .transpose()?;
        let limit = usize::try_from(page.limit()).unwrap_or(usize::MAX);
        let mut found: Vec<AccessEntry> = self
            .rows()
            .entries
            .iter()
            .filter(|((owner, id), entry)| {
                *owner == tenant && after.is_none_or(|after| *id > after) && filter.passes(entry)
            })
            .map(|(_, entry)| entry.clone())
            .take(limit + 1)
            .collect();
        let more = found.len() > limit;
        found.truncate(limit);
        Ok(hodor_kernel::Page {
            next_cursor: more
                .then(|| {
                    found
                        .last()
                        .map(|last| hodor_kernel::Cursor::new(last.id().to_string()))
                })
                .flatten(),
            items: found,
        })
    }

    async fn allowing(
        &self,
        uow: &mut dyn UnitOfWork,
        namespace: &Namespace,
        permission: &PermissionName,
        resource_id: &str,
        principals: &[Subject],
        limit: usize,
    ) -> Result<Vec<AccessEntry>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .rows()
            .entries
            .iter()
            .filter(|((owner, _), entry)| {
                *owner == tenant && entry.allows(namespace, permission, resource_id, principals)
            })
            .map(|(_, entry)| entry.clone())
            .take(limit)
            .collect())
    }
}

/// The ports under test.
#[derive(Clone)]
pub struct AccessListPorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store of permissions, which entries name.
    pub roles: &'a dyn NativeRoleStore,
    /// The store under test.
    pub entries: &'a dyn AccessListStore,
}

impl std::fmt::Debug for AccessListPorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessListPorts").finish_non_exhaustive()
    }
}

/// Runs `work` in a unit of work of `tenant` and commits it.
async fn with_entries<T>(
    ports: &AccessListPorts<'_>,
    tenant: &TenantContext,
    work: impl for<'u> FnOnce(
        &'u dyn AccessListStore,
        &'u mut dyn UnitOfWork,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<T, DomainError>> + Send + 'u>,
    >,
) -> Result<T, DomainError> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    let result = work(ports.entries, uow.as_mut()).await;
    if result.is_ok() {
        uow.commit().await.expect("commit");
    }
    result
}

/// Runs every rule a store of access control lists must obey. Each run
/// uses tenants of its own, so runs can share one database.
///
/// # Panics
///
/// Panics if the implementation breaks a rule.
#[allow(clippy::too_many_lines)]
pub async fn run_access_list_contract(ports: AccessListPorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let documents = Namespace::parse("urn:example:documents").expect("namespace");
    let billing = Namespace::parse("https://billing.example.com").expect("namespace");
    let read = contract_permission("document:read");
    let write = contract_permission("document:write");
    // Times with whole microseconds, as storage keeps them.
    let at = Timestamp::UNIX_EPOCH + time::Duration::days(20_000);
    for (owner, namespace, permission) in [
        (&tenant, &documents, &read),
        (&tenant, &documents, &write),
        (&tenant, &billing, &read),
        (&elsewhere, &documents, &read),
    ] {
        let declared = PermissionDefinition::new(namespace.clone(), permission.clone(), "")
            .expect("permission");
        let mut uow = ports.units_of_work.begin(owner).await.expect("begin");
        ports
            .roles
            .put_permission(uow.as_mut(), &declared)
            .await
            .expect("permission");
        uow.commit().await.expect("commit");
    }
    let finance =
        Subject::new(SubjectKind::Group, "0190f5b2-6a3e-7c1d-9b2a-1f2e3d4c5b60").expect("group");
    let ana =
        Subject::new(SubjectKind::User, "0190f5b2-6a3e-7c1d-9b2a-1f2e3d4c5b6a").expect("user");
    let billing_client = Subject::new(SubjectKind::Client, "billing-service").expect("client");
    let entry =
        |namespace: &Namespace, permission: &PermissionName, resource: &str, who: &Subject| {
            AccessEntry::new(
                AccessEntryId::generate(),
                namespace.clone(),
                permission.clone(),
                resource,
                who.clone(),
                at,
            )
            .expect("entry")
        };

    // Entries are stored and read back as they were.
    let shared = entry(&documents, &read, "d-42", &finance);
    let for_ana = entry(&documents, &write, "d-42", &ana);
    let other_document = entry(&documents, &read, "d-43", &billing_client);
    let other_server = entry(&billing, &read, "d-42", &finance);
    for kept in [&shared, &for_ana, &other_document, &other_server] {
        let kept = kept.clone();
        let inserted = with_entries(&ports, &tenant, |s, u| {
            Box::pin(async move { s.insert(u, &kept).await })
        })
        .await;
        assert_eq!(inserted.ok(), Some(true));
    }
    let id = shared.id();
    let read_back = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move { s.get(u, id).await })
    })
    .await
    .expect("get");
    assert_eq!(read_back.as_ref(), Some(&shared));

    // The same grant again is not stored twice, and is found.
    let again = entry(&documents, &read, "d-42", &finance);
    let probe = again.clone();
    let inserted = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move { s.insert(u, &probe).await })
    })
    .await;
    assert_eq!(inserted.ok(), Some(false));
    let found = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move { s.same_as(u, &again).await })
    })
    .await
    .expect("same");
    assert_eq!(found.as_ref(), Some(&shared));

    // An entry that names a permission the resource server does not
    // declare is refused.
    let undeclared = entry(&billing, &write, "d-42", &finance);
    assert!(
        with_entries(&ports, &tenant, |s, u| Box::pin(async move {
            s.insert(u, &undeclared).await
        }))
        .await
        .is_err()
    );

    // An entry allows only on its own resource, to its own principals.
    let (space, permission) = (documents.clone(), read.clone());
    let principals = vec![ana.clone(), finance.clone()];
    let allowing = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move {
            s.allowing(u, &space, &permission, "d-42", &principals, 64)
                .await
        })
    })
    .await
    .expect("allowing");
    assert_eq!(allowing, std::slice::from_ref(&shared));
    for (resource, principals) in [
        ("d-43", vec![ana.clone(), finance.clone()]),
        ("d-42", vec![ana.clone()]),
        ("d-42", vec![billing_client.clone()]),
    ] {
        let (space, permission) = (documents.clone(), read.clone());
        let allowing = with_entries(&ports, &tenant, |s, u| {
            Box::pin(async move {
                s.allowing(u, &space, &permission, resource, &principals, 64)
                    .await
            })
        })
        .await
        .expect("allowing");
        assert!(allowing.is_empty(), "{resource} {allowing:?}");
    }
    let (space, permission) = (documents.clone(), read.clone());
    let principals = vec![billing_client.clone()];
    let allowing = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move {
            s.allowing(u, &space, &permission, "d-43", &principals, 64)
                .await
        })
    })
    .await
    .expect("allowing");
    assert_eq!(allowing, std::slice::from_ref(&other_document));

    // An entry of another tenant is never read.
    let theirs = entry(&documents, &read, "d-42", &ana);
    let kept = theirs.clone();
    with_entries(&ports, &elsewhere, |s, u| {
        Box::pin(async move { s.insert(u, &kept).await })
    })
    .await
    .expect("their entry");
    let (space, permission) = (documents.clone(), read.clone());
    let principals = vec![ana.clone()];
    let allowing = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move {
            s.allowing(u, &space, &permission, "d-42", &principals, 64)
                .await
        })
    })
    .await
    .expect("allowing");
    assert!(allowing.is_empty(), "{allowing:?}");
    let id = theirs.id();
    let reached = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move { s.get(u, id).await })
    })
    .await
    .expect("get");
    assert_eq!(reached, None);
    let removed = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move { s.remove(u, id).await })
    })
    .await
    .expect("remove");
    assert_eq!(removed, None);
    let filter = AccessEntryFilter::of(documents.clone());
    let listed = with_entries(&ports, &elsewhere, |s, u| {
        Box::pin(async move {
            s.list(u, &filter, &hodor_kernel::PageRequest::default())
                .await
        })
    })
    .await
    .expect("list");
    assert_eq!(listed.items, std::slice::from_ref(&theirs));

    // Listing: one resource server, oldest first, a page at a time,
    // narrowed by kind, resource and principal.
    let filter = AccessEntryFilter::of(documents.clone());
    let first = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move {
            s.list(u, &filter, &hodor_kernel::PageRequest::new(Some(2), None))
                .await
        })
    })
    .await
    .expect("list");
    assert_eq!(first.items, [shared.clone(), for_ana.clone()]);
    let cursor = first.next_cursor.clone().expect("more");
    let filter = AccessEntryFilter::of(documents.clone());
    let second = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move {
            s.list(
                u,
                &filter,
                &hodor_kernel::PageRequest::new(Some(2), Some(cursor)),
            )
            .await
        })
    })
    .await
    .expect("list");
    assert_eq!(second.items, std::slice::from_ref(&other_document));
    assert_eq!(second.next_cursor, None);
    let narrowed = AccessEntryFilter {
        resource_kind: Some("document".to_owned()),
        resource_id: Some("d-42".to_owned()),
        principal: Some(finance.clone()),
        ..AccessEntryFilter::of(documents.clone())
    };
    let listed = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move {
            s.list(u, &narrowed, &hodor_kernel::PageRequest::default())
                .await
        })
    })
    .await
    .expect("list");
    assert_eq!(listed.items, std::slice::from_ref(&shared));
    let filter = AccessEntryFilter::of(documents.clone());
    let refused = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move {
            s.list(
                u,
                &filter,
                &hodor_kernel::PageRequest::new(None, Some(hodor_kernel::Cursor::new("nonsense"))),
            )
            .await
        })
    })
    .await;
    assert_eq!(
        refused
            .map(|page| page.items.len())
            .map_err(|e| e.code().to_owned()),
        Err("request.query_invalid".to_owned())
    );

    // Removing answers what was removed, once.
    let id = for_ana.id();
    let removed = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move { s.remove(u, id).await })
    })
    .await
    .expect("remove");
    assert_eq!(removed, Some(for_ana.clone()));
    let removed = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move { s.remove(u, id).await })
    })
    .await
    .expect("remove");
    assert_eq!(removed, None);

    // Removing a permission removes the entries that name it, and only in
    // its tenant.
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert!(
        ports
            .roles
            .remove_permission(uow.as_mut(), &documents, &read)
            .await
            .expect("remove permission")
    );
    uow.commit().await.expect("commit");
    let filter = AccessEntryFilter::of(documents.clone());
    let listed = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move {
            s.list(u, &filter, &hodor_kernel::PageRequest::default())
                .await
        })
    })
    .await
    .expect("list");
    assert!(listed.items.is_empty(), "{:?}", listed.items);
    let filter = AccessEntryFilter::of(billing.clone());
    let listed = with_entries(&ports, &tenant, |s, u| {
        Box::pin(async move {
            s.list(u, &filter, &hodor_kernel::PageRequest::default())
                .await
        })
    })
    .await
    .expect("list");
    assert_eq!(listed.items, [other_server]);
    let filter = AccessEntryFilter::of(documents.clone());
    let listed = with_entries(&ports, &elsewhere, |s, u| {
        Box::pin(async move {
            s.list(u, &filter, &hodor_kernel::PageRequest::default())
                .await
        })
    })
    .await
    .expect("list");
    assert_eq!(listed.items, [theirs]);
}

/// The ports under test.
#[derive(Clone)]
pub struct NativeRolePorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub roles: &'a dyn NativeRoleStore,
}

impl std::fmt::Debug for NativeRolePorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeRolePorts").finish_non_exhaustive()
    }
}

/// Runs `work` in a unit of work of `tenant` and commits it.
async fn in_tenant<T>(
    ports: &NativeRolePorts<'_>,
    tenant: &TenantContext,
    work: impl for<'u> FnOnce(
        &'u dyn NativeRoleStore,
        &'u mut dyn UnitOfWork,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<T, DomainError>> + Send + 'u>,
    >,
) -> Result<T, DomainError> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    let result = work(ports.roles, uow.as_mut()).await;
    if result.is_ok() {
        uow.commit().await.expect("commit");
    }
    result
}

fn contract_key(namespace: &str, name: &str) -> RoleKey {
    RoleKey::new(
        Namespace::parse(namespace).expect("namespace"),
        RoleName::parse(name).expect("name"),
    )
}

fn contract_permission(value: &str) -> PermissionName {
    PermissionName::parse(value).expect("permission")
}

fn contract_role(
    key: RoleKey,
    permissions: &[&str],
    includes: &[RoleKey],
    at: Timestamp,
) -> RoleDefinition {
    RoleDefinition::new(
        key,
        RoleContents {
            description: "a role".to_owned(),
            permissions: permissions.iter().map(|p| contract_permission(p)).collect(),
            includes: includes.iter().cloned().collect(),
            conditions: BTreeMap::new(),
        },
        at,
    )
    .expect("role")
}

/// Runs every rule a native role store must obey. Each run uses tenants of
/// its own, so runs can share one database.
///
/// # Panics
///
/// Panics if the implementation breaks a rule.
#[allow(clippy::too_many_lines)]
pub async fn run_native_role_contract(ports: NativeRolePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let documents = Namespace::parse("urn:example:documents").expect("namespace");
    let billing = Namespace::parse("https://billing.example.com").expect("namespace");
    // Times with whole microseconds, as storage keeps them.
    let at = Timestamp::UNIX_EPOCH + time::Duration::days(20_000);

    // The revision starts at zero and every raise is one more.
    let revision = in_tenant(&ports, &tenant, |s, u| s.revision(u)).await;
    assert_eq!(revision.ok(), Some(0));
    assert_eq!(
        in_tenant(&ports, &tenant, |s, u| s.raise_revision(u))
            .await
            .ok(),
        Some(1)
    );
    assert_eq!(
        in_tenant(&ports, &tenant, |s, u| s.raise_revision(u))
            .await
            .ok(),
        Some(2)
    );
    assert_eq!(
        in_tenant(&ports, &tenant, |s, u| s.revision(u)).await.ok(),
        Some(2)
    );
    assert_eq!(
        in_tenant(&ports, &elsewhere, |s, u| s.revision(u))
            .await
            .ok(),
        Some(0)
    );

    // Permissions are listed by name, and putting again describes again.
    for (name, description) in [
        ("document:write", "change documents"),
        ("document:read", "see documents"),
    ] {
        let permission =
            PermissionDefinition::new(documents.clone(), contract_permission(name), description)
                .expect("permission");
        in_tenant(&ports, &tenant, |s, u| {
            Box::pin(async move { s.put_permission(u, &permission).await })
        })
        .await
        .expect("put permission");
    }
    let payment =
        PermissionDefinition::new(billing.clone(), contract_permission("invoice:pay"), "")
            .expect("permission");
    in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.put_permission(u, &payment).await })
    })
    .await
    .expect("put permission");
    let described = PermissionDefinition::new(
        documents.clone(),
        contract_permission("document:read"),
        "read documents",
    )
    .expect("permission");
    let again = described.clone();
    in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.put_permission(u, &again).await })
    })
    .await
    .expect("describe again");
    let space = documents.clone();
    let listed = in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.permissions(u, &space).await })
    })
    .await
    .expect("permissions");
    let names: Vec<&str> = listed.iter().map(|p| p.name().as_str()).collect();
    assert_eq!(names, ["document:read", "document:write"]);
    assert_eq!(listed[0], described);
    let space = documents.clone();
    let theirs = in_tenant(&ports, &elsewhere, |s, u| {
        Box::pin(async move { s.permissions(u, &space).await })
    })
    .await
    .expect("permissions");
    assert!(theirs.is_empty());

    // Roles keep what they hold and include, and are listed by namespace and name.
    let viewer = contract_role(
        contract_key("urn:example:documents", "viewer"),
        &["document:read"],
        &[],
        at,
    );
    let editor = contract_role(
        contract_key("urn:example:documents", "editor"),
        &["document:write"],
        &[viewer.key().clone()],
        at,
    );
    let support = contract_role(
        contract_key("https://billing.example.com", "support"),
        &["invoice:pay"],
        &[editor.key().clone()],
        at,
    );
    for role in [viewer.clone(), editor.clone(), support.clone()] {
        in_tenant(&ports, &tenant, |s, u| {
            Box::pin(async move { s.put_role(u, &role).await })
        })
        .await
        .expect("put role");
    }
    let roles = in_tenant(&ports, &tenant, |s, u| s.roles(u))
        .await
        .expect("roles");
    assert_eq!(roles, [support.clone(), editor.clone(), viewer.clone()]);
    assert!(
        in_tenant(&ports, &elsewhere, |s, u| s.roles(u))
            .await
            .expect("roles")
            .is_empty()
    );

    // A role that names a permission or a role that does not exist is refused.
    let undeclared = contract_role(
        contract_key("urn:example:documents", "odd"),
        &["document:delete"],
        &[],
        at,
    );
    assert!(
        in_tenant(&ports, &tenant, |s, u| Box::pin(async move {
            s.put_role(u, &undeclared).await
        }))
        .await
        .is_err()
    );
    let dangling = contract_role(
        contract_key("urn:example:documents", "odd"),
        &[],
        &[contract_key("urn:example:documents", "missing")],
        at,
    );
    assert!(
        in_tenant(&ports, &tenant, |s, u| Box::pin(async move {
            s.put_role(u, &dangling).await
        }))
        .await
        .is_err()
    );
    // Nor in another tenant, where the permissions are not declared.
    let foreign = viewer.clone();
    assert!(
        in_tenant(&ports, &elsewhere, |s, u| Box::pin(async move {
            s.put_role(u, &foreign).await
        }))
        .await
        .is_err()
    );

    // Putting a role again replaces what it holds and includes.
    let later = at + time::Duration::minutes(5);
    let replaced = editor
        .replaced(
            RoleContents {
                description: "edits".to_owned(),
                permissions: [
                    contract_permission("document:read"),
                    contract_permission("document:write"),
                ]
                .into(),
                includes: std::collections::BTreeSet::new(),
                conditions: [(
                    contract_permission("document:write"),
                    Condition::parse(
                        "has(resource.attributes.department)\n  && resource.attributes.department == \"sales\"",
                    )
                    .expect("condition"),
                )]
                .into(),
            },
            later,
        )
        .expect("replaced");
    let put = replaced.clone();
    in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.put_role(u, &put).await })
    })
    .await
    .expect("replace role");
    let roles = in_tenant(&ports, &tenant, |s, u| s.roles(u))
        .await
        .expect("roles");
    assert_eq!(roles[1], replaced);
    let back = editor.clone();
    in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.put_role(u, &back).await })
    })
    .await
    .expect("restore role");

    // Removing a permission removes it from every role.
    let space = documents.clone();
    let removed = in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move {
            s.remove_permission(u, &space, &contract_permission("document:read"))
                .await
        })
    })
    .await;
    assert_eq!(removed.ok(), Some(true));
    let space = documents.clone();
    let removed = in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move {
            s.remove_permission(u, &space, &contract_permission("document:read"))
                .await
        })
    })
    .await;
    assert_eq!(removed.ok(), Some(false));
    let roles = in_tenant(&ports, &tenant, |s, u| s.roles(u))
        .await
        .expect("roles");
    assert!(
        roles[2].contents().permissions.is_empty(),
        "the viewer lost its permission"
    );

    // Assignments: by principal, role and scope; putting again replaces the start and end.
    let ana =
        Subject::new(SubjectKind::User, "0190f5b2-6a3e-7c1d-9b2a-1f2e3d4c5b6a").expect("user");
    let billing_client = Subject::new(SubjectKind::Client, "billing-service").expect("client");
    let portal = ApplicationReference::parse("portal").expect("application");
    let whole = RoleAssignment::new(
        ana.clone(),
        editor.key().clone(),
        AssignmentScope::Tenant,
        None,
        None,
        at,
    )
    .expect("assignment");
    let scoped = RoleAssignment::new(
        ana.clone(),
        viewer.key().clone(),
        AssignmentScope::Application(portal.clone()),
        Some(at),
        Some(later),
        at,
    )
    .expect("assignment");
    let for_client = RoleAssignment::new(
        billing_client.clone(),
        support.key().clone(),
        AssignmentScope::Tenant,
        None,
        Some(later),
        at,
    )
    .expect("assignment");
    for assignment in [whole.clone(), scoped.clone(), for_client.clone()] {
        in_tenant(&ports, &tenant, |s, u| {
            Box::pin(async move { s.put_assignment(u, &assignment).await })
        })
        .await
        .expect("put assignment");
    }
    let principal = ana.clone();
    let held = in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.assignments_of(u, &principal).await })
    })
    .await
    .expect("assignments");
    assert_eq!(held, [whole.clone(), scoped.clone()]);
    let ended = RoleAssignment::new(
        ana.clone(),
        editor.key().clone(),
        AssignmentScope::Tenant,
        None,
        Some(later),
        later,
    )
    .expect("assignment");
    let put = ended.clone();
    in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.put_assignment(u, &put).await })
    })
    .await
    .expect("replace assignment");
    let principal = ana.clone();
    let held = in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.assignments_of(u, &principal).await })
    })
    .await
    .expect("assignments");
    assert_eq!(held, [ended, scoped.clone()]);
    let principal = billing_client.clone();
    let held = in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.assignments_of(u, &principal).await })
    })
    .await
    .expect("assignments");
    assert_eq!(held, [for_client]);
    // An assignment of a role that does not exist is refused.
    let nowhere = RoleAssignment::new(
        ana.clone(),
        contract_key("urn:example:documents", "missing"),
        AssignmentScope::Tenant,
        None,
        None,
        at,
    )
    .expect("assignment");
    assert!(
        in_tenant(&ports, &tenant, |s, u| Box::pin(async move {
            s.put_assignment(u, &nowhere).await
        }))
        .await
        .is_err()
    );
    // Another tenant sees none of them.
    let principal = ana.clone();
    let theirs = in_tenant(&ports, &elsewhere, |s, u| {
        Box::pin(async move { s.assignments_of(u, &principal).await })
    })
    .await
    .expect("assignments");
    assert!(theirs.is_empty());

    // Removing an assignment says whether there was one.
    let (principal, role, scope) = (ana.clone(), viewer.key().clone(), scoped.scope().clone());
    let removed = in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.remove_assignment(u, &principal, &role, &scope).await })
    })
    .await;
    assert_eq!(removed.ok(), Some(true));
    let (principal, role, scope) = (ana.clone(), viewer.key().clone(), scoped.scope().clone());
    let removed = in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.remove_assignment(u, &principal, &role, &scope).await })
    })
    .await;
    assert_eq!(removed.ok(), Some(false));

    // A role another role includes cannot be removed; removing a role
    // removes its assignments.
    let key = editor.key().clone();
    let refused = in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.remove_role(u, &key).await })
    })
    .await;
    assert_eq!(
        refused.map_err(|e| e.code().to_owned()),
        Err("authorization.role_in_use".to_owned())
    );
    let key = support.key().clone();
    let removed = in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.remove_role(u, &key).await })
    })
    .await;
    assert_eq!(removed.ok(), Some(true));
    let key = editor.key().clone();
    let removed = in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.remove_role(u, &key).await })
    })
    .await;
    assert_eq!(removed.ok(), Some(true));
    let key = editor.key().clone();
    let removed = in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.remove_role(u, &key).await })
    })
    .await;
    assert_eq!(removed.ok(), Some(false));
    let principal = ana.clone();
    let held = in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.assignments_of(u, &principal).await })
    })
    .await
    .expect("assignments");
    assert!(held.is_empty());
    let principal = billing_client;
    let held = in_tenant(&ports, &tenant, |s, u| {
        Box::pin(async move { s.assignments_of(u, &principal).await })
    })
    .await
    .expect("assignments");
    assert!(held.is_empty());
    let roles = in_tenant(&ports, &tenant, |s, u| s.roles(u))
        .await
        .expect("roles");
    assert_eq!(roles.len(), 1);
    // The built-in roles are not among the stored ones.
    assert!(
        roles
            .iter()
            .all(|role| role.key() != &RoleKey::built_in(Role::TenantAdministrator))
    );
}

/// A stand-in for the condition language, for the tests of this context.
/// It knows five conditions: `true` and `false` hold or do not, `fail`
/// fails when it runs, `invalid` and `costly` are refused when compiled
/// with `authorization.condition_invalid` and
/// `authorization.condition_too_costly`. Any other text is refused as
/// invalid. It counts how many times conditions ran.
#[derive(Debug, Clone, Default)]
pub struct FakeConditionLanguage {
    runs: Arc<Mutex<usize>>,
}

impl FakeConditionLanguage {
    /// How many times a condition it compiled ran.
    #[must_use]
    pub fn runs(&self) -> usize {
        *self.runs.lock().unwrap_or_else(|e| e.into_inner())
    }
}

struct FakeCompiled {
    text: String,
    runs: Arc<Mutex<usize>>,
}

impl CompiledCondition for FakeCompiled {
    fn holds(&self, _input: &ConditionInput, _time_limit: Duration) -> Result<bool, DomainError> {
        *self.runs.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        match self.text.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(crate::api::condition_failed(
                "the stand-in was told to fail",
            )),
        }
    }
}

impl ConditionLanguage for FakeConditionLanguage {
    fn compile(&self, condition: &Condition) -> Result<Arc<dyn CompiledCondition>, DomainError> {
        match condition.as_str() {
            "true" | "false" | "fail" => Ok(Arc::new(FakeCompiled {
                text: condition.as_str().to_owned(),
                runs: Arc::clone(&self.runs),
            })),
            "costly" => Err(crate::api::condition_too_costly("the stand-in says so")),
            _ => Err(crate::api::condition_invalid(
                "the stand-in knows only five conditions",
            )),
        }
    }
}

/// The record of decisions kept in memory.
#[derive(Debug, Clone, Default)]
pub struct InMemoryDecisionLog {
    settings: Arc<Mutex<BTreeMap<TenantId, crate::api::DecisionLogSettings>>>,
    records: Arc<Mutex<Vec<(TenantId, crate::api::DecisionRecord)>>>,
    failing: Arc<Mutex<bool>>,
}

impl InMemoryDecisionLog {
    /// Makes every later call fail, as storage that is down would.
    pub fn fail(&self, failing: bool) {
        *self.failing.lock().unwrap_or_else(|e| e.into_inner()) = failing;
    }

    /// Every record of a tenant, in the order they were added.
    #[must_use]
    pub fn records_of(&self, tenant: TenantId) -> Vec<crate::api::DecisionRecord> {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(owner, _)| *owner == tenant)
            .map(|(_, record)| record.clone())
            .collect()
    }

    fn check(&self) -> Result<(), DomainError> {
        if *self.failing.lock().unwrap_or_else(|e| e.into_inner()) {
            Err(DomainError::internal(
                "test.storage_down",
                "storage is down",
            ))
        } else {
            Ok(())
        }
    }
}

#[async_trait::async_trait]
impl crate::api::DecisionLogStore for InMemoryDecisionLog {
    async fn settings(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Option<crate::api::DecisionLogSettings>, DomainError> {
        self.check()?;
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&tenant)
            .cloned())
    }

    async fn put_settings(
        &self,
        uow: &mut dyn UnitOfWork,
        settings: &crate::api::DecisionLogSettings,
        _now: Timestamp,
    ) -> Result<(), DomainError> {
        self.check()?;
        let tenant = uow.tenant().tenant_id();
        self.settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tenant, settings.clone());
        Ok(())
    }

    async fn append(
        &self,
        uow: &mut dyn UnitOfWork,
        records: &[crate::api::DecisionRecord],
    ) -> Result<(), DomainError> {
        self.check()?;
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.records.lock().unwrap_or_else(|e| e.into_inner());
        for record in records {
            let known = rows
                .iter()
                .any(|(owner, kept)| *owner == tenant && kept.decision_id == record.decision_id);
            if !known {
                rows.push((tenant, record.clone()));
            }
        }
        Ok(())
    }

    async fn count_denials(
        &self,
        uow: &mut dyn UnitOfWork,
        from: Timestamp,
        until: Timestamp,
    ) -> Result<Vec<(Timestamp, u64)>, DomainError> {
        self.check()?;
        let tenant = uow.tenant().tenant_id();
        let mut counts: std::collections::BTreeMap<Timestamp, u64> =
            std::collections::BTreeMap::new();
        for record in self.records_of(tenant) {
            if record.effect == crate::api::Effect::Deny
                && record.decided_at >= from
                && record.decided_at < until
            {
                let seconds = record.decided_at.unix_timestamp();
                let hour = Timestamp::from_unix_timestamp(seconds - seconds.rem_euclid(3600))
                    .unwrap_or(Timestamp::UNIX_EPOCH);
                *counts.entry(hour).or_default() += 1;
            }
        }
        Ok(counts.into_iter().collect())
    }

    async fn page(
        &self,
        uow: &mut dyn UnitOfWork,
        filter: &crate::api::DecisionFilter,
        page: &hodor_kernel::PageRequest,
    ) -> Result<hodor_kernel::Page<crate::api::DecisionRecord>, DomainError> {
        self.check()?;
        let tenant = uow.tenant().tenant_id();
        let mut found: Vec<crate::api::DecisionRecord> = self
            .records_of(tenant)
            .into_iter()
            .filter(|record| filter.matches(record))
            .collect();
        found.sort_by(|a, b| {
            (b.decided_at, b.decision_id.as_uuid()).cmp(&(a.decided_at, a.decision_id.as_uuid()))
        });
        let skip = match page.cursor() {
            None => 0,
            Some(cursor) => cursor.as_str().parse::<usize>().map_err(|_| {
                DomainError::invalid(
                    "request.query_invalid",
                    "the cursor is not one of this list",
                )
            })?,
        };
        let limit = usize::try_from(page.limit()).unwrap_or(usize::MAX);
        let items: Vec<_> = found.iter().skip(skip).take(limit).cloned().collect();
        let next = skip + items.len();
        Ok(hodor_kernel::Page {
            next_cursor: (next < found.len()).then(|| hodor_kernel::Cursor::new(next.to_string())),
            items,
        })
    }
}

/// What the contract suite of a record of decisions needs.
#[derive(Clone)]
pub struct DecisionLogPorts<'a> {
    /// Units of work over the same storage as `store`.
    pub units_of_work: &'a dyn hodor_kernel::UnitOfWorkFactory,
    /// The store under test.
    pub store: &'a dyn crate::api::DecisionLogStore,
}

impl std::fmt::Debug for DecisionLogPorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecisionLogPorts").finish_non_exhaustive()
    }
}

/// A record for the contract suite, decided `seconds` after a fixed moment.
#[must_use]
pub fn sample_decision_record(
    seconds: i64,
    effect: crate::api::Effect,
    subject: &str,
) -> crate::api::DecisionRecord {
    crate::api::DecisionRecord {
        decision_id: crate::api::DecisionId::generate(),
        namespace: "https://documents.example.com".to_owned(),
        subject_kind: crate::api::SubjectKind::User,
        subject_id: subject.to_owned(),
        action: "read".to_owned(),
        resource_type: "document".to_owned(),
        resource_id: Some("42".to_owned()),
        effect,
        reason: "by_script".to_owned(),
        engine: Some("native".to_owned()),
        policy_version: Some("7".to_owned()),
        decided_at: Timestamp::UNIX_EPOCH
            + time::Duration::days(20_000)
            + time::Duration::seconds(seconds),
        duration_microseconds: 120,
        input: serde_json::json!({ "subject": { "attributes": { "status": "active" } } }),
        masked: vec!["subject.attributes.email".to_owned()],
    }
}

/// The behaviour every store of the record of decisions must have.
///
/// # Panics
///
/// When the store does not behave as the port says.
pub async fn run_decision_log_contract(ports: DecisionLogPorts<'_>) {
    use crate::api::{DecisionFilter, DecisionLogMode, DecisionLogSettings, Effect, MaskPath};
    use hodor_kernel::PageRequest;

    let tenant = TenantContext::assume(TenantId::generate());
    let other = TenantContext::assume(TenantId::generate());
    let now = Timestamp::UNIX_EPOCH + time::Duration::days(20_000);

    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert_eq!(
        ports.store.settings(uow.as_mut()).await.expect("settings"),
        None
    );
    let settings = DecisionLogSettings::new(
        DecisionLogMode::Sampled { allow_percent: 10 },
        vec![MaskPath::parse("subject.attributes.email").expect("mask")],
        90,
    )
    .expect("settings");
    ports
        .store
        .put_settings(uow.as_mut(), &settings, now)
        .await
        .expect("put settings");
    uow.commit().await.expect("commit");

    let first = sample_decision_record(1, Effect::Allow, "ana");
    let second = sample_decision_record(2, Effect::Deny, "bea");
    let third = sample_decision_record(3, Effect::Deny, "ana");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert_eq!(
        ports.store.settings(uow.as_mut()).await.expect("settings"),
        Some(settings)
    );
    ports
        .store
        .append(
            uow.as_mut(),
            &[first.clone(), second.clone(), third.clone()],
        )
        .await
        .expect("append");
    // The same decision again is kept once.
    ports
        .store
        .append(uow.as_mut(), std::slice::from_ref(&first))
        .await
        .expect("append again");
    uow.commit().await.expect("commit");

    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    let all = ports
        .store
        .page(
            uow.as_mut(),
            &DecisionFilter::default(),
            &PageRequest::new(Some(2), None),
        )
        .await
        .expect("page");
    assert_eq!(all.items, [third.clone(), second.clone()], "newest first");
    let rest = ports
        .store
        .page(
            uow.as_mut(),
            &DecisionFilter::default(),
            &PageRequest::new(Some(2), all.next_cursor.clone()),
        )
        .await
        .expect("next page");
    assert_eq!(rest.items, std::slice::from_ref(&first));
    assert_eq!(rest.next_cursor, None);

    let denied_to_ana = DecisionFilter {
        effect: Some(Effect::Deny),
        subject: Some((crate::api::SubjectKind::User, "ana".to_owned())),
        ..DecisionFilter::default()
    };
    let found = ports
        .store
        .page(uow.as_mut(), &denied_to_ana, &PageRequest::default())
        .await
        .expect("filtered");
    assert_eq!(found.items, std::slice::from_ref(&third));
    let window = DecisionFilter {
        from: Some(second.decided_at),
        to: Some(third.decided_at),
        namespace: Some("https://documents.example.com".to_owned()),
        ..DecisionFilter::default()
    };
    let found = ports
        .store
        .page(uow.as_mut(), &window, &PageRequest::default())
        .await
        .expect("window");
    assert_eq!(found.items, std::slice::from_ref(&second));

    // Denials by hour: the two of the first hour, and one two hours later.
    let mut later = sample_decision_record(7_201, Effect::Deny, "bea");
    later.namespace = "https://other.example.com".to_owned();
    let indeterminate = sample_decision_record(7_202, Effect::Indeterminate, "bea");
    ports
        .store
        .append(uow.as_mut(), &[later.clone(), indeterminate])
        .await
        .expect("append later");
    let day = now;
    let counted = ports
        .store
        .count_denials(uow.as_mut(), day, day + time::Duration::hours(3))
        .await
        .expect("denials");
    assert_eq!(
        counted,
        [(day, 2), (day + time::Duration::hours(2), 1)],
        "denials only, by hour"
    );
    let after_the_first = ports
        .store
        .count_denials(
            uow.as_mut(),
            second.decided_at + time::Duration::seconds(1),
            later.decided_at,
        )
        .await
        .expect("denials");
    assert_eq!(after_the_first, [(day, 1)], "from included, until excluded");
    uow.commit().await.expect("commit");

    // Another tenant sees neither the records nor the settings.
    let mut uow = ports.units_of_work.begin(&other).await.expect("begin");
    assert_eq!(
        ports.store.settings(uow.as_mut()).await.expect("settings"),
        None
    );
    let found = ports
        .store
        .page(
            uow.as_mut(),
            &DecisionFilter::default(),
            &PageRequest::default(),
        )
        .await
        .expect("other page");
    assert!(found.items.is_empty());
    assert!(
        ports
            .store
            .count_denials(uow.as_mut(), now, now + time::Duration::days(1))
            .await
            .expect("other denials")
            .is_empty()
    );
}
