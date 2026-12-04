//! What the identity context needs from storage.

use crate::domain::attribute::AttributeDefinition;
use crate::domain::break_glass::BreakGlassAccount;
use crate::domain::group::{Group, GroupMember};
use crate::domain::identifier::{IdentifierKind, NormalizedIdentifier};
use crate::domain::organization::{
    Invitation, InvitationId, Membership, Organization, Unit, UnitId,
};
use crate::domain::user::{User, UserKind};
use hodor_kernel::list::ListQuery;
use hodor_kernel::{
    Caller, DomainError, GroupId, OrganizationId, Page, Timestamp, UnitOfWork, UserId,
};

/// Stores and loads users with their login identifiers. Every method works
/// inside the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait UserRepository: Send + Sync {
    /// Stores a new user.
    ///
    /// # Errors
    ///
    /// Returns a `Conflict` error with code `identity.identifier_taken` if
    /// another user of the tenant already has one of the login identifiers.
    async fn insert(&self, uow: &mut dyn UnitOfWork, user: &User) -> Result<(), DomainError>;

    /// Loads a user of the tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn get(&self, uow: &mut dyn UnitOfWork, id: UserId) -> Result<Option<User>, DomainError>;

    /// Loads the user of the tenant who has the given login identifier.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn find_by_identifier(
        &self,
        uow: &mut dyn UnitOfWork,
        identifier: &NormalizedIdentifier,
    ) -> Result<Option<User>, DomainError>;

    /// Returns up to `limit` users of the tenant in the order they were
    /// created, starting after the given user.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
        after: Option<UserId>,
        limit: u32,
    ) -> Result<Vec<User>, DomainError>;

    /// The page of the tenant's users `query` asks for: those that match its filters
    /// and its search, in its order, after its cursor, as
    /// `ListQuery::select` reads them.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        query: &ListQuery,
    ) -> Result<Page<User>, DomainError>;

    /// Stores changes to a user loaded earlier, including changes to the
    /// login identifiers.
    ///
    /// The user's version must be the one that was loaded. On success the
    /// stored version is one higher.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` with code `identity.user_modified_concurrently`
    /// if the stored version differs, `Conflict` with code
    /// `identity.identifier_taken` if a login identifier belongs to another
    /// user, and `NotFound` if the user does not exist in the tenant.
    async fn update(&self, uow: &mut dyn UnitOfWork, user: &User) -> Result<(), DomainError>;

    /// Which of `ids` are users of the tenant, in any status.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn existing(
        &self,
        uow: &mut dyn UnitOfWork,
        ids: &[UserId],
    ) -> Result<Vec<UserId>, DomainError> {
        let mut found = Vec::new();
        for &id in ids {
            if self.get(uow, id).await?.is_some() {
                found.push(id);
            }
        }
        Ok(found)
    }

    /// Every value of the custom attribute `name` the tenant's people
    /// hold.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn attribute_values(
        &self,
        uow: &mut dyn UnitOfWork,
        name: &str,
    ) -> Result<Vec<serde_json::Value>, DomainError>;

    /// Removes every value of the custom attribute `name` from the
    /// tenant's people, each person's version moving on. Answers how many
    /// held one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove_attribute(
        &self,
        uow: &mut dyn UnitOfWork,
        name: &str,
        now: Timestamp,
    ) -> Result<u64, DomainError>;
}

/// Stores the tenant's schema of custom attributes. Every method works
/// inside the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait AttributeSchemaRepository: Send + Sync {
    /// Takes the tenant's lock on its schema until the unit of work ends,
    /// so that changes of the schema are made one at a time, and holds
    /// every definition of the tenant against a change of values, which
    /// waits until the unit of work ends.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn lock(&self, uow: &mut dyn UnitOfWork) -> Result<(), DomainError>;

    /// Every attribute of the tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn all(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<AttributeDefinition>, DomainError>;

    /// Every attribute of the tenant, each held under a shared lock until
    /// the unit of work ends: for a change of values, so that a change of
    /// the schema waits for it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn all_for_values(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<AttributeDefinition>, DomainError>;

    /// Stores a new attribute.
    ///
    /// # Errors
    ///
    /// `Conflict` with `identity.attribute_modified_concurrently` if the
    /// tenant already has one of the name.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        definition: &AttributeDefinition,
    ) -> Result<(), DomainError>;

    /// Stores a change of an attribute loaded earlier, at the version it
    /// was loaded at. On success the stored version is one higher.
    ///
    /// # Errors
    ///
    /// `Conflict` with `identity.attribute_modified_concurrently` if the
    /// stored version differs or the attribute is gone.
    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        definition: &AttributeDefinition,
    ) -> Result<(), DomainError>;

    /// Removes an attribute. Answers whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(&self, uow: &mut dyn UnitOfWork, name: &str) -> Result<bool, DomainError>;
}

/// Stores and loads groups and their members. Every method works inside
/// the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait GroupRepository: Send + Sync {
    /// Stores a new group.
    ///
    /// # Errors
    ///
    /// `Conflict` with code `identity.group_name_taken` if another group
    /// of the tenant has the same name without regard to case.
    async fn insert(&self, uow: &mut dyn UnitOfWork, group: &Group) -> Result<(), DomainError>;

    /// Loads a group of the tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: GroupId,
    ) -> Result<Option<Group>, DomainError>;

    /// Returns up to `limit` groups in the order they were created,
    /// starting after the given group.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
        after: Option<GroupId>,
        limit: u32,
    ) -> Result<Vec<Group>, DomainError>;

    /// The page of the tenant's groups `query` asks for: those that match its filters
    /// and its search, in its order, after its cursor, as
    /// `ListQuery::select` reads them.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        query: &ListQuery,
    ) -> Result<Page<Group>, DomainError>;

    /// Stores a change of name or description of a group loaded earlier.
    /// The version must be the one that was loaded; the stored one is one
    /// higher.
    ///
    /// # Errors
    ///
    /// `Conflict` with code `identity.group_modified_concurrently` if the
    /// stored version differs, `identity.group_name_taken` if the name is
    /// another group's, and `NotFound` if the group does not exist.
    async fn update(&self, uow: &mut dyn UnitOfWork, group: &Group) -> Result<(), DomainError>;

    /// Deletes a group with every membership it is part of, and says how
    /// many direct members it had; `None` if it did not exist.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn delete(
        &self,
        uow: &mut dyn UnitOfWork,
        id: GroupId,
    ) -> Result<Option<u64>, DomainError>;

    /// Adds a member to a group, and says whether it was not one already.
    /// The group and the member exist in the tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn add_member(
        &self,
        uow: &mut dyn UnitOfWork,
        group: GroupId,
        member: GroupMember,
        now: Timestamp,
    ) -> Result<bool, DomainError>;

    /// Takes a member out of a group, and says whether it was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove_member(
        &self,
        uow: &mut dyn UnitOfWork,
        group: GroupId,
        member: GroupMember,
    ) -> Result<bool, DomainError>;

    /// Returns up to `limit` direct members of a group, users before
    /// groups, each in the order of their identifiers, starting after the
    /// given member.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn members(
        &self,
        uow: &mut dyn UnitOfWork,
        group: GroupId,
        after: Option<GroupMember>,
        limit: u32,
    ) -> Result<Vec<GroupMember>, DomainError>;

    /// Waits for, and takes until the unit of work ends, the tenant's one
    /// lock on nesting, so that changes to it happen one after the other.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn lock_nesting(&self, uow: &mut dyn UnitOfWork) -> Result<(), DomainError>;

    /// Every link from a group to a group inside it, container first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn nesting(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<(GroupId, GroupId)>, DomainError>;

    /// The groups a user is directly in.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn groups_of(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
    ) -> Result<Vec<GroupId>, DomainError>;
}

/// The tenant's bound on the depth of groups.
#[async_trait::async_trait]
pub trait GroupPolicy: Send + Sync {
    /// The deepest a group of the tenant may be, read in the unit of work
    /// of the change.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn max_depth(&self, uow: &mut dyn UnitOfWork) -> Result<u8, DomainError>;
}

/// Stores and loads organizations, their units and their members. Every
/// method works inside the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait OrganizationRepository: Send + Sync {
    /// Stores a new organization.
    ///
    /// # Errors
    ///
    /// `Conflict` with code `identity.organization_name_taken` if another
    /// organization of the tenant has the name without regard to case.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        organization: &Organization,
    ) -> Result<(), DomainError>;

    /// Loads an organization of the tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: OrganizationId,
    ) -> Result<Option<Organization>, DomainError>;

    /// Returns up to `limit` organizations in the order they were created,
    /// starting after the given one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
        after: Option<OrganizationId>,
        limit: u32,
    ) -> Result<Vec<Organization>, DomainError>;

    /// The page of the tenant's organizations `query` asks for: those that match its filters
    /// and its search, in its order, after its cursor, as
    /// `ListQuery::select` reads them.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        query: &ListQuery,
    ) -> Result<Page<Organization>, DomainError>;

    /// Stores a change of an organization loaded earlier, with optimistic
    /// locking as for groups.
    ///
    /// # Errors
    ///
    /// `Conflict` with code `identity.organization_modified_concurrently`
    /// or `identity.organization_name_taken`, and `NotFound`.
    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        organization: &Organization,
    ) -> Result<(), DomainError>;

    /// Deletes an organization with its units and memberships, and says
    /// how many members it had; `None` if it did not exist.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn delete(
        &self,
        uow: &mut dyn UnitOfWork,
        id: OrganizationId,
    ) -> Result<Option<u64>, DomainError>;

    /// Waits for, and holds until the unit of work ends, the
    /// organization's lock on its tree of units.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn lock_tree(
        &self,
        uow: &mut dyn UnitOfWork,
        organization: OrganizationId,
    ) -> Result<(), DomainError>;

    /// Every unit of an organization, in the order of their identifiers.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn units(
        &self,
        uow: &mut dyn UnitOfWork,
        organization: OrganizationId,
    ) -> Result<Vec<Unit>, DomainError>;

    /// Stores a new unit, or replaces one with the same identifier.
    ///
    /// # Errors
    ///
    /// `Conflict` with code `identity.unit_name_taken` if a unit with the
    /// same parent has the name without regard to case.
    async fn save_unit(&self, uow: &mut dyn UnitOfWork, unit: &Unit) -> Result<(), DomainError>;

    /// Deletes a unit that has no unit below it, taking every member out
    /// of it; says whether it existed.
    ///
    /// # Errors
    ///
    /// `Conflict` with code `identity.unit_not_empty` if a unit is below it.
    async fn delete_unit(
        &self,
        uow: &mut dyn UnitOfWork,
        organization: OrganizationId,
        unit: UnitId,
    ) -> Result<bool, DomainError>;

    /// Loads a user's membership of an organization.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn membership(
        &self,
        uow: &mut dyn UnitOfWork,
        organization: OrganizationId,
        user: UserId,
    ) -> Result<Option<Membership>, DomainError>;

    /// Stores a membership, adding it or replacing its units. The units
    /// belong to the organization.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn save_membership(
        &self,
        uow: &mut dyn UnitOfWork,
        membership: &Membership,
    ) -> Result<(), DomainError>;

    /// Ends a membership, and says whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove_membership(
        &self,
        uow: &mut dyn UnitOfWork,
        organization: OrganizationId,
        user: UserId,
    ) -> Result<bool, DomainError>;

    /// Returns up to `limit` memberships of an organization in the order
    /// of the users' identifiers, starting after the given user.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn members(
        &self,
        uow: &mut dyn UnitOfWork,
        organization: OrganizationId,
        after: Option<UserId>,
        limit: u32,
    ) -> Result<Vec<Membership>, DomainError>;

    /// Every membership of a user, in the order of the organizations'
    /// identifiers.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn memberships_of(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
    ) -> Result<Vec<Membership>, DomainError>;
}

/// Stores invitations to organizations. Every method works inside the
/// tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait InvitationRepository: Send + Sync {
    /// Stores a new invitation. The organization has no pending one for
    /// the same address: the caller withdrew it first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        invitation: &Invitation,
    ) -> Result<(), DomainError>;

    /// Withdraws the pending invitation of an organization to an address,
    /// if there is one, and says which it was.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn withdraw_pending(
        &self,
        uow: &mut dyn UnitOfWork,
        organization: OrganizationId,
        email: &str,
        now: Timestamp,
    ) -> Result<Option<InvitationId>, DomainError>;

    /// Withdraws one pending invitation of an organization, and says
    /// whether it was pending.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn withdraw(
        &self,
        uow: &mut dyn UnitOfWork,
        organization: OrganizationId,
        id: InvitationId,
        now: Timestamp,
    ) -> Result<bool, DomainError>;

    /// The invitation whose token has the given hash, whatever its status.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find_by_hash(
        &self,
        uow: &mut dyn UnitOfWork,
        token_hash: &[u8; 32],
    ) -> Result<Option<Invitation>, DomainError>;

    /// Marks an invitation accepted by `user` if it is good at `now`. Of
    /// any number of calls at the same moment, exactly one gets `true`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn use_up(
        &self,
        uow: &mut dyn UnitOfWork,
        id: InvitationId,
        user: UserId,
        now: Timestamp,
    ) -> Result<bool, DomainError>;

    /// The pending invitations of an organization, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn pending(
        &self,
        uow: &mut dyn UnitOfWork,
        organization: OrganizationId,
    ) -> Result<Vec<Invitation>, DomainError>;
}

/// Stores what only a service account or an agent has, its owners, and
/// lists workloads by kind. Every method works inside the tenant the unit
/// of work is bound to.
#[async_trait::async_trait]
pub trait WorkloadRepository: Send + Sync {
    /// Returns up to `limit` users of `kind` that are not Deleted, in the
    /// order they were created, starting after the given user.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
        kind: UserKind,
        after: Option<UserId>,
        limit: u32,
    ) -> Result<Vec<User>, DomainError>;

    /// The page of the users of `kind` that are not Deleted `query` asks for: those that match its filters
    /// and its search, in its order, after its cursor, as
    /// `ListQuery::select` reads them.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        kind: UserKind,
        query: &ListQuery,
    ) -> Result<Page<User>, DomainError>;

    /// The owners of `workload`, in the order they became owners, and by
    /// identifier among those that became owners at the same moment.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn owners(
        &self,
        uow: &mut dyn UnitOfWork,
        workload: UserId,
    ) -> Result<Vec<UserId>, DomainError>;

    /// Makes `owners` the owners of `workload`: those it had keep when
    /// they became owners, the others become owners at `now`, and anyone
    /// else stops being one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails, or refuses a user that is not
    /// one of the tenant.
    async fn replace_owners(
        &self,
        uow: &mut dyn UnitOfWork,
        workload: UserId,
        owners: &[UserId],
        now: Timestamp,
    ) -> Result<(), DomainError>;

    /// Forgets every owner of `workload`, when it is deleted.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn forget_owners(
        &self,
        uow: &mut dyn UnitOfWork,
        workload: UserId,
    ) -> Result<(), DomainError>;
}

/// Ends whatever a person holds when an administrator suspends or removes
/// them: their sessions, and their grants with what was issued from them.
/// The composition root implements it with the session and OAuth contexts,
/// which this context does not depend on.
#[async_trait::async_trait]
pub trait PersonAccess: Send + Sync {
    /// Ends what `person` holds, with `reason`, in the caller's unit of
    /// work, so that it ends together with the change of status or not at
    /// all.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails. After an error the unit of work
    /// must be abandoned.
    async fn revoke_access(
        &self,
        uow: &mut dyn UnitOfWork,
        person: UserId,
        reason: &'static str,
        caller: Caller,
    ) -> Result<(), DomainError>;
}

/// Erases what the other contexts keep of a person when the person is
/// marked Deleted. See `docs/architecture/contexts/identity.md`, "Erasure".
/// The composition root implements it over the tables of every context,
/// which this context does not depend on.
#[async_trait::async_trait]
pub trait PersonalDataEraser: Send + Sync {
    /// Removes the rows of `person` from every other context, and those
    /// found by `identifiers`, the person's login identifiers as each kind
    /// normalizes them, in the caller's unit of work, before this context
    /// erases its own part.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails. After an error the unit of work
    /// must be abandoned.
    async fn erase(
        &self,
        uow: &mut dyn UnitOfWork,
        person: UserId,
        identifiers: &[(IdentifierKind, String)],
    ) -> Result<(), DomainError>;
}

/// Ends whatever a service account or an agent holds when it is disabled
/// or deleted: its access tokens, and anything else issued for it. The
/// composition root implements it with the OAuth and session contexts,
/// which this context does not depend on.
#[async_trait::async_trait]
pub trait WorkloadAccess: Send + Sync {
    /// Ends what `workload` holds, with `reason`, in the caller's unit of
    /// work, so that it ends together with the change of status or not
    /// at all.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails. After an error the unit of work
    /// must be abandoned.
    async fn revoke_access(
        &self,
        uow: &mut dyn UnitOfWork,
        workload: UserId,
        reason: &'static str,
        caller: Caller,
    ) -> Result<(), DomainError>;

    /// Revokes the credentials `workload` holds, its API keys, when it is
    /// deleted, in the caller's unit of work. Disabling a workload does not
    /// call this: its keys are refused while it is disabled, and work again
    /// when it is enabled.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails. After an error the unit of work
    /// must be abandoned.
    async fn revoke_credentials(
        &self,
        uow: &mut dyn UnitOfWork,
        workload: UserId,
        caller: Caller,
    ) -> Result<(), DomainError>;
}

/// Stores the marks of the tenant's break-glass accounts. Every method
/// works inside the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait BreakGlassAccountStore: Send + Sync {
    /// Loads the mark of a person, if they are marked.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Option<BreakGlassAccount>, DomainError>;

    /// Stores a mark, replacing the person's mark if there is one.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` with `identity.user_not_found` when the person is
    /// not a user of the tenant, or an error if storage fails.
    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        account: &BreakGlassAccount,
    ) -> Result<(), DomainError>;

    /// Takes a person's mark away. Answers whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(&self, uow: &mut dyn UnitOfWork, user_id: UserId) -> Result<bool, DomainError>;

    /// Every mark of the tenant, oldest mark first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<BreakGlassAccount>, DomainError>;
}
