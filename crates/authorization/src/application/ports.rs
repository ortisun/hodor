//! What the authorization context needs from storage and from the other
//! contexts.

use crate::domain::access_list::{AccessEntry, AccessEntryFilter, AccessEntryId};
use crate::domain::binding::EngineBinding;
use crate::domain::condition::{Condition, ConditionInput};
use crate::domain::decision_log::{DecisionFilter, DecisionLogSettings, DecisionRecord};
use crate::domain::native::{
    AssignmentScope, PermissionDefinition, PermissionName, RoleAssignment, RoleDefinition, RoleKey,
};
use crate::domain::request::{Attributes, Namespace, Subject};
use crate::domain::role::Role;
use hodor_kernel::{DomainError, Page, PageRequest, TenantContext, Timestamp, UnitOfWork, UserId};
use std::sync::Arc;
use std::time::Duration;

/// Stores which user holds which role. Every method works inside the
/// tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait RoleAssignmentStore: Send + Sync {
    /// Gives a user a role. Returns whether anything changed: `false` if
    /// the user already held it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn assign(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
        role: Role,
        now: Timestamp,
    ) -> Result<bool, DomainError>;

    /// Takes a role away. Returns whether anything changed: `false` if
    /// the user did not hold it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn revoke(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
        role: Role,
    ) -> Result<bool, DomainError>;

    /// The roles a user holds in the tenant, in a fixed order.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn roles_of(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Vec<Role>, DomainError>;

    /// Every user who holds a role in the tenant, with their roles in a
    /// fixed order and when they were first given one; the earliest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn holders(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<RoleHolder>, DomainError>;
}

/// A user who holds at least one role in a tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleHolder {
    /// The user.
    pub user_id: UserId,
    /// The roles they hold, in a fixed order.
    pub roles: Vec<Role>,
    /// When the earliest of the roles they hold was given.
    pub since: Timestamp,
}

/// Stores a tenant's bindings. Every method works inside the tenant the
/// unit of work is bound to.
#[async_trait::async_trait]
pub trait EngineBindingStore: Send + Sync {
    /// Stores a binding, replacing the one of the same namespace.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        binding: &EngineBinding,
    ) -> Result<(), DomainError>;

    /// The binding of a namespace, if there is one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or what is stored is not a valid
    /// binding.
    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        namespace: &Namespace,
    ) -> Result<Option<EngineBinding>, DomainError>;

    /// Every binding of the tenant, ordered by namespace.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or what is stored is not a valid
    /// binding.
    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<EngineBinding>, DomainError>;

    /// Removes the binding of a namespace. Returns whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        namespace: &Namespace,
    ) -> Result<bool, DomainError>;
}

/// Resolves what Hodor knows about a subject: a user of the identity
/// context or a client of the OAuth context.
#[async_trait::async_trait]
pub trait SubjectAttributeSource: Send + Sync {
    /// The attributes of `subject` in `tenant`. A subject Hodor does not
    /// know has none: it is not told apart from one that has none.
    ///
    /// # Errors
    ///
    /// Returns an error if they cannot be resolved.
    async fn attributes_of(
        &self,
        tenant: &TenantContext,
        subject: &Subject,
    ) -> Result<Attributes, DomainError>;
}

/// Stores a tenant's permissions, roles and assignments of native
/// role-based access control, and its role revision. Every method works
/// inside the tenant the unit of work is bound to. The built-in roles of
/// `hodor:admin` are not stored here: their assignments go through
/// [`RoleAssignmentStore`].
#[async_trait::async_trait]
pub trait NativeRoleStore: Send + Sync {
    /// Raises the tenant's role revision and returns the new one. Called
    /// first in every transaction that changes roles, so that it also
    /// keeps two such transactions of one tenant from running at once.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn raise_revision(&self, uow: &mut dyn UnitOfWork) -> Result<u64, DomainError>;

    /// The tenant's role revision: zero before anything was changed.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn revision(&self, uow: &mut dyn UnitOfWork) -> Result<u64, DomainError>;

    /// Stores a permission, replacing its description if it exists.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn put_permission(
        &self,
        uow: &mut dyn UnitOfWork,
        permission: &PermissionDefinition,
    ) -> Result<(), DomainError>;

    /// Removes a permission, and removes it from every role. Returns
    /// whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove_permission(
        &self,
        uow: &mut dyn UnitOfWork,
        namespace: &Namespace,
        permission: &PermissionName,
    ) -> Result<bool, DomainError>;

    /// The permissions of a resource server, ordered by name.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn permissions(
        &self,
        uow: &mut dyn UnitOfWork,
        namespace: &Namespace,
    ) -> Result<Vec<PermissionDefinition>, DomainError>;

    /// Stores a role with what it holds and includes, replacing the role of
    /// the same key.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails, or a permission or an included
    /// role it names does not exist.
    async fn put_role(
        &self,
        uow: &mut dyn UnitOfWork,
        role: &RoleDefinition,
    ) -> Result<(), DomainError>;

    /// Every role of the tenant, ordered by namespace and name.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or what is stored is not a valid
    /// role.
    async fn roles(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<RoleDefinition>, DomainError>;

    /// Removes a role and its assignments. Returns whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails, or another role includes it.
    async fn remove_role(
        &self,
        uow: &mut dyn UnitOfWork,
        key: &RoleKey,
    ) -> Result<bool, DomainError>;

    /// Stores an assignment, replacing the one of the same principal, role
    /// and scope.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails, or the role does not exist.
    async fn put_assignment(
        &self,
        uow: &mut dyn UnitOfWork,
        assignment: &RoleAssignment,
    ) -> Result<(), DomainError>;

    /// Removes the assignment of a role to a principal with a scope.
    /// Returns whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove_assignment(
        &self,
        uow: &mut dyn UnitOfWork,
        principal: &Subject,
        role: &RoleKey,
        scope: &AssignmentScope,
    ) -> Result<bool, DomainError>;

    /// A principal's assignments of roles the tenant defined, ordered by
    /// role and scope. Assignments of the built-in roles are not among
    /// them.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or what is stored is not valid.
    async fn assignments_of(
        &self,
        uow: &mut dyn UnitOfWork,
        principal: &Subject,
    ) -> Result<Vec<RoleAssignment>, DomainError>;
}

/// Stores a tenant's entries of access control lists. Every method works
/// inside the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait AccessListStore: Send + Sync {
    /// Stores a new entry. Returns `false`, and stores nothing, when an
    /// entry for the same principal, permission and resource exists.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails, or the permission is not
    /// declared for the entry's resource server.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        entry: &AccessEntry,
    ) -> Result<bool, DomainError>;

    /// The entry that gives what `entry` gives: the same principal,
    /// permission, resource and resource server, whatever its identifier.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or what is stored is not valid.
    async fn same_as(
        &self,
        uow: &mut dyn UnitOfWork,
        entry: &AccessEntry,
    ) -> Result<Option<AccessEntry>, DomainError>;

    /// One entry, by its identifier.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or what is stored is not valid.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AccessEntryId,
    ) -> Result<Option<AccessEntry>, DomainError>;

    /// Removes an entry, and answers it, or nothing if there was none.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or what is stored is not valid.
    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AccessEntryId,
    ) -> Result<Option<AccessEntry>, DomainError>;

    /// One page of the entries that pass `filter`, oldest first. The
    /// cursor is the identifier of the last entry of the page before.
    ///
    /// # Errors
    ///
    /// `request.query_invalid` for a cursor this store did not make, and
    /// storage errors.
    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
        filter: &AccessEntryFilter,
        page: &PageRequest,
    ) -> Result<Page<AccessEntry>, DomainError>;

    /// The entries that let one of `principals` do `permission` to the
    /// resource `resource_id` of `namespace`, oldest first, at most
    /// `limit`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or what is stored is not valid.
    async fn allowing(
        &self,
        uow: &mut dyn UnitOfWork,
        namespace: &Namespace,
        permission: &PermissionName,
        resource_id: &str,
        principals: &[Subject],
        limit: usize,
    ) -> Result<Vec<AccessEntry>, DomainError>;
}

/// Checks and compiles conditions. The native engine and `RoleService`
/// know conditions only through this port; `hodor-authorization-native`
/// implements it over Common Expression Language (Decision 0025).
pub trait ConditionLanguage: Send + Sync {
    /// Checks a condition and compiles it.
    ///
    /// # Errors
    ///
    /// - `authorization.condition_invalid` if it does not parse, names a
    ///   variable other than `subject`, `resource`, `action` and `context`,
    ///   or uses what conditions do not offer.
    /// - `authorization.condition_too_costly` if it is too large or nests
    ///   comprehensions too deep.
    fn compile(&self, condition: &Condition) -> Result<Arc<dyn CompiledCondition>, DomainError>;
}

/// A condition ready to run any number of times.
pub trait CompiledCondition: Send + Sync {
    /// Runs the condition against `input`, giving up at `time_limit`.
    /// Gives whether it holds.
    ///
    /// # Errors
    ///
    /// `authorization.condition_failed` if it gives something other than a
    /// boolean, reads what the input does not carry, goes past its bounds
    /// or fails in any other way.
    fn holds(&self, input: &ConditionInput, time_limit: Duration) -> Result<bool, DomainError>;
}

/// Stores the record of decisions and the tenant's settings for it. Every
/// method works inside the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait DecisionLogStore: Send + Sync {
    /// The tenant's settings; `None` when it never set any.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or what is stored is not valid.
    async fn settings(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Option<DecisionLogSettings>, DomainError>;

    /// Replaces the tenant's settings.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn put_settings(
        &self,
        uow: &mut dyn UnitOfWork,
        settings: &DecisionLogSettings,
        now: Timestamp,
    ) -> Result<(), DomainError>;

    /// Adds records. A record whose decision is already recorded is kept
    /// once.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn append(
        &self,
        uow: &mut dyn UnitOfWork,
        records: &[DecisionRecord],
    ) -> Result<(), DomainError>;

    /// One page of the records that pass `filter`, newest first.
    ///
    /// # Errors
    ///
    /// `request.query_invalid` for a cursor this store did not make, and
    /// storage errors.
    async fn page(
        &self,
        uow: &mut dyn UnitOfWork,
        filter: &DecisionFilter,
        page: &PageRequest,
    ) -> Result<Page<DecisionRecord>, DomainError>;

    /// Counts the records whose effect is `deny` decided at or after
    /// `from` and before `until`, by the hour, in UTC, they were decided
    /// in: the start of each hour that has any, and how many, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn count_denials(
        &self,
        uow: &mut dyn UnitOfWork,
        from: Timestamp,
        until: Timestamp,
    ) -> Result<Vec<(Timestamp, u64)>, DomainError>;
}
