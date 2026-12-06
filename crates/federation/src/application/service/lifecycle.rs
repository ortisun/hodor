//! A provider's lifecycle after it signs a person in: the groups its
//! mappings give and take away, the disable policy the worker applies a
//! batch at a time, and the memberships no mapping backs any more.
//!
//! See `docs/architecture/contexts/federation.md`, "Disabling a provider"
//! and "Groups from a provider", and Decision 0130.

use super::{
    FederationService, GROUPS_AT_MAPPING_CHANGED, GROUPS_AT_SIGN_IN, GROUPS_AT_UNLINK,
    PROOF_ADMINISTRATOR, PROVIDER_DISABLED,
};
use crate::application::ports::MappedMembership;
use crate::domain::event::FederationEvent;
use crate::domain::lifecycle::{
    DisablePolicy, GroupClaims, PEOPLE_PER_BATCH, group_changes, mapped_groups,
};
use crate::domain::provider::{IdentityProvider, ProviderId};
use hodor_identity::api::GroupMember;
use hodor_kernel::{Caller, DomainError, ErrorKind, GroupId, TenantContext, UnitOfWork, UserId};
use std::collections::{BTreeMap, BTreeSet};

/// How far one pass of the worker took a provider's disable policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PolicyProgress {
    /// How many people this batch reached.
    pub people: u32,
    /// Whether the run reached its last person and was removed.
    pub finished: bool,
}

impl FederationService {
    /// Gives and takes away the groups `provider`'s mappings name, for
    /// `user`, from the claims a sign-in read, in the caller's unit of
    /// work: each group the person belongs in and is not a direct member
    /// of is given and recorded; each the provider gave that they no
    /// longer belong in is taken away, unless a claim that could not be
    /// read decides it. Records `federation.groups_synchronized` when
    /// something changed. Nothing happens when groups are not wired.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub(crate) async fn synchronize_groups(
        &self,
        uow: &mut dyn UnitOfWork,
        provider: &IdentityProvider,
        user: UserId,
        claims: &GroupClaims,
    ) -> Result<(), DomainError> {
        let Some(mapped) = &self.mapped else {
            return Ok(());
        };
        let mappings = &provider.snapshot().settings.group_mappings;
        let records = mapped.memberships.of_person(uow, user).await?;
        let given: BTreeSet<GroupId> = records
            .iter()
            .filter(|record| record.provider_id == provider.id())
            .map(|record| record.group_id)
            .collect();
        if mappings.is_empty() && given.is_empty() {
            return Ok(());
        }
        let belong = mapped_groups(mappings, claims);
        let direct: BTreeSet<GroupId> = mapped
            .groups
            .direct_groups_in(uow, user)
            .await?
            .into_iter()
            .collect();
        let changes = group_changes(&belong, &direct, &given);
        let caller = Caller::system();
        let now = self.clock.now();
        let mut added = Vec::new();
        for group in changes.give {
            match mapped
                .groups
                .add_member_in(uow, group, GroupMember::User(user), caller)
                .await
            {
                Ok(_) => {}
                // A group deleted since the mapping was saved gives nothing,
                // and the record that named it goes.
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    mapped
                        .memberships
                        .remove(uow, provider.id(), user, group)
                        .await?;
                    continue;
                }
                Err(error) => return Err(error),
            }
            mapped
                .memberships
                .insert(
                    uow,
                    &MappedMembership {
                        provider_id: provider.id(),
                        user_id: user,
                        group_id: group,
                        given_at: now,
                    },
                )
                .await?;
            added.push(group);
        }
        let removed = self
            .take_away(uow, provider.id(), user, &changes.take_away, &records)
            .await?;
        if !added.is_empty() || !removed.is_empty() {
            self.record(
                uow,
                caller,
                &FederationEvent::GroupsSynchronized {
                    provider_id: provider.id(),
                    user_id: user,
                    added,
                    removed,
                    unknown_claims: belong.unknown_claims,
                    through: GROUPS_AT_SIGN_IN,
                },
            )?;
        }
        Ok(())
    }

    /// Takes away every group `provider_id` gave `user`, in the caller's
    /// unit of work, recording why with `through`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub(crate) async fn take_away_given(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        user: UserId,
        through: &'static str,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let Some(mapped) = &self.mapped else {
            return Ok(());
        };
        let records = mapped.memberships.of_person(uow, user).await?;
        let given: BTreeSet<GroupId> = records
            .iter()
            .filter(|record| record.provider_id == provider_id)
            .map(|record| record.group_id)
            .collect();
        if given.is_empty() {
            return Ok(());
        }
        let removed = self
            .take_away(uow, provider_id, user, &given, &records)
            .await?;
        if !removed.is_empty() {
            self.record(
                uow,
                caller,
                &FederationEvent::GroupsSynchronized {
                    provider_id,
                    user_id: user,
                    added: Vec::new(),
                    removed,
                    unknown_claims: 0,
                    through,
                },
            )?;
        }
        Ok(())
    }

    /// Removes the records of `groups` that `provider_id` gave `user`, and
    /// each membership no other provider's record holds. `records` are
    /// every record of the person, read before. Answers the groups whose
    /// records were removed.
    async fn take_away(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        user: UserId,
        groups: &BTreeSet<GroupId>,
        records: &[MappedMembership],
    ) -> Result<Vec<GroupId>, DomainError> {
        let Some(mapped) = &self.mapped else {
            return Ok(Vec::new());
        };
        let mut removed = Vec::new();
        for &group in groups {
            if !mapped
                .memberships
                .remove(uow, provider_id, user, group)
                .await?
            {
                continue;
            }
            removed.push(group);
            let held_by_another = records
                .iter()
                .any(|record| record.group_id == group && record.provider_id != provider_id);
            if held_by_another {
                continue;
            }
            match mapped
                .groups
                .remove_member_in(uow, group, GroupMember::User(user), Caller::system())
                .await
            {
                Ok(_) => {}
                // The group was deleted, and its members with it.
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(removed)
    }

    /// Applies the next batch of a provider's disable policy, as the
    /// worker's job `provider_policies` does: in one unit of work, the next
    /// 100 people linked to it, by identifier, after the last one done,
    /// lose their sessions and grants, and under `unlink` their links and
    /// the groups it gave them; the run moves past them, or is removed
    /// when nobody is left and `federation.provider_policy_applied`
    /// records it. Answers `None` when the provider has no run, or another
    /// worker holds it.
    ///
    /// # Errors
    ///
    /// Returns an internal error when sessions are not wired, and an error
    /// if storage fails; nothing of the batch is then kept.
    pub async fn apply_policy(
        &self,
        tenant: &TenantContext,
        id: ProviderId,
    ) -> Result<Option<PolicyProgress>, DomainError> {
        let Some(sessions) = self.sessions.clone() else {
            return Err(DomainError::internal(
                "federation.sessions_not_configured",
                "this installation cannot end the sessions of a provider's people",
            ));
        };
        let mut uow = self.units_of_work.begin(tenant).await?;
        let Some(mut provider) = self.providers.take_for_run(uow.as_mut(), id).await? else {
            return Ok(None);
        };
        let Some(run) = provider.snapshot().policy_run else {
            return Ok(None);
        };
        let people = self
            .links
            .people_of(uow.as_mut(), id, run.after, PEOPLE_PER_BATCH)
            .await?;
        let caller = Caller::system();
        for &person in &people {
            sessions
                .end(uow.as_mut(), person, PROVIDER_DISABLED, caller)
                .await?;
            if run.policy == DisablePolicy::Unlink {
                let removed = self
                    .links
                    .remove_of_person(uow.as_mut(), id, person)
                    .await?;
                for _ in 0..removed {
                    self.record(
                        uow.as_mut(),
                        caller,
                        &FederationEvent::IdentityUnlinked {
                            provider_id: id,
                            user_id: person,
                            through: PROVIDER_DISABLED,
                            proof: PROOF_ADMINISTRATOR,
                        },
                    )?;
                }
                self.take_away_given(uow.as_mut(), id, person, GROUPS_AT_UNLINK, caller)
                    .await?;
            }
        }
        let count = u32::try_from(people.len()).unwrap_or(u32::MAX);
        let finished = count < PEOPLE_PER_BATCH;
        if let Some(&last) = people.last() {
            provider.advance_run(last, count);
        }
        if finished && let Some(done) = provider.finish_run() {
            self.record(
                uow.as_mut(),
                caller,
                &FederationEvent::ProviderPolicyApplied {
                    provider_id: id,
                    alias: provider.alias().as_str().to_owned(),
                    policy: done.policy.as_str(),
                    people: done.people,
                    complete: true,
                },
            )?;
        }
        self.providers.update(uow.as_mut(), &provider).await?;
        uow.commit().await?;
        Ok(Some(PolicyProgress {
            people: count,
            finished,
        }))
    }

    /// Takes away the memberships that no mapping backs any more, as the
    /// worker's job `mapped_groups` does: up to 100 of the tenant's records
    /// whose group none of their provider's mappings gives, in one unit of
    /// work, each membership unless another provider's record holds it.
    /// Answers how many people it reached.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn take_away_unbacked(&self, tenant: &TenantContext) -> Result<u32, DomainError> {
        let Some(mapped) = self.mapped.clone() else {
            return Ok(0);
        };
        let mut uow = self.units_of_work.begin(tenant).await?;
        let unbacked = mapped
            .memberships
            .unbacked(uow.as_mut(), PEOPLE_PER_BATCH)
            .await?;
        if unbacked.is_empty() {
            return Ok(0);
        }
        let mut people: BTreeMap<(ProviderId, UserId), BTreeSet<GroupId>> = BTreeMap::new();
        for record in &unbacked {
            people
                .entry((record.provider_id, record.user_id))
                .or_default()
                .insert(record.group_id);
        }
        let caller = Caller::system();
        for ((provider_id, user), groups) in &people {
            let records = mapped.memberships.of_person(uow.as_mut(), *user).await?;
            let removed = self
                .take_away(uow.as_mut(), *provider_id, *user, groups, &records)
                .await?;
            if !removed.is_empty() {
                self.record(
                    uow.as_mut(),
                    caller,
                    &FederationEvent::GroupsSynchronized {
                        provider_id: *provider_id,
                        user_id: *user,
                        added: Vec::new(),
                        removed,
                        unknown_claims: 0,
                        through: GROUPS_AT_MAPPING_CHANGED,
                    },
                )?;
            }
        }
        uow.commit().await?;
        Ok(u32::try_from(people.len()).unwrap_or(u32::MAX))
    }
}
