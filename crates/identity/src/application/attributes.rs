//! The use cases of custom attributes: the tenant's schema, and a person's
//! values checked against it.
//!
//! Specified in `docs/architecture/contexts/identity.md`, "Custom
//! attributes", and Decision 0113.

use crate::application::ports::{AttributeSchemaRepository, UserRepository};
use crate::application::service::IdentityService;
use crate::domain::attribute::{
    AttributeDefinition, AttributeEvent, AttributeSchema, AttributeSettings, attribute_matches,
    attribute_named, attribute_value,
};
use crate::domain::user::User;
use hodor_kernel::list::ListQuery;
use hodor_kernel::{
    Caller, Clock, DomainError, EventEnvelope, EventMetadata, Page, TenantContext, UnitOfWork,
    UnitOfWorkFactory, UserId,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Who changes a person's values, which says what they may change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttributeChange {
    /// An administrator, through the interface: every value, replaced,
    /// each in its type's own JSON form.
    Administrator(BTreeMap<String, Value>),
    /// The person, on the account page: the values they may edit,
    /// replaced; the others kept.
    Person(BTreeMap<String, Value>),
    /// An operator, through `hodor-cli`: some values given as text, set or
    /// cleared, the others kept; every required attribute must hold a
    /// value after.
    Operator(Vec<(String, Option<String>)>),
}

/// Whether the definition a `PUT` stored was new.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Defined {
    /// The attribute did not exist.
    Created,
    /// The attribute existed and was replaced, or was already as given.
    Replaced,
}

/// The use cases of custom attributes.
#[derive(Clone)]
pub struct AttributeService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    schema: Arc<dyn AttributeSchemaRepository>,
    users: Arc<dyn UserRepository>,
    identity: IdentityService,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for AttributeService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttributeService").finish_non_exhaustive()
    }
}

fn not_found() -> DomainError {
    DomainError::not_found(
        "identity.attribute_not_found",
        "the tenant has no such attribute",
    )
}

impl AttributeService {
    /// Wires the use cases to their ports. `identity` is the service of the
    /// same users, through which a person's values are stored.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        schema: Arc<dyn AttributeSchemaRepository>,
        users: Arc<dyn UserRepository>,
        identity: IdentityService,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            units_of_work,
            schema,
            users,
            identity,
            clock,
        }
    }

    /// Adds an attribute to the schema, or replaces the one of that name.
    ///
    /// # Errors
    ///
    /// `identity.attribute_definition_invalid`,
    /// `identity.attribute_name_reserved`, `identity.attribute_type_fixed`,
    /// `identity.attribute_values_out_of_bounds`,
    /// `identity.attribute_scim_attribute_taken`,
    /// `identity.too_many_attributes`, or
    /// `identity.attribute_modified_concurrently`.
    pub async fn define(
        &self,
        tenant: &TenantContext,
        name: &str,
        settings: AttributeSettings,
        caller: Caller,
    ) -> Result<(AttributeDefinition, Defined), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.schema.lock(uow.as_mut()).await?;
        let schema = AttributeSchema::new(self.schema.all(uow.as_mut()).await?);
        let now = self.clock.now();
        let (definition, defined, event) = if let Some(existing) = schema.get(name) {
            let mut definition = existing.clone();
            let event = definition.change(settings, now)?;
            (definition, Defined::Replaced, event)
        } else {
            let (definition, event) = AttributeDefinition::define(name, settings, now)?;
            (definition, Defined::Created, Some(event))
        };
        let Some(event) = event else {
            return Ok((definition, defined));
        };
        schema.check_with(&definition)?;
        if defined == Defined::Replaced {
            // Under the lock no value changes, so what is read here is
            // what the new bounds must hold.
            let held = self.users.attribute_values(uow.as_mut(), name).await?;
            let broken = held.iter().filter(|value| !definition.holds(value)).count();
            if broken > 0 {
                return Err(DomainError::conflict(
                    "identity.attribute_values_out_of_bounds",
                    format!(
                        "the new bounds of {name} leave out the values of {broken} of the \
                         tenant's people; change those values first"
                    ),
                )
                .with_detail(name));
            }
            self.schema.update(uow.as_mut(), &definition).await?;
        } else {
            self.schema.insert(uow.as_mut(), &definition).await?;
        }
        record(uow.as_mut(), self.clock.as_ref(), &caller, &event)?;
        uow.commit().await?;
        Ok((
            AttributeDefinition::from_snapshot(as_stored(&definition, defined)),
            defined,
        ))
    }

    /// An attribute of the tenant.
    ///
    /// # Errors
    ///
    /// `NotFound` with `identity.attribute_not_found`.
    pub async fn get(
        &self,
        tenant: &TenantContext,
        name: &str,
    ) -> Result<AttributeDefinition, DomainError> {
        self.schema(tenant)
            .await?
            .get(name)
            .cloned()
            .ok_or_else(not_found)
    }

    /// The tenant's schema.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn schema(&self, tenant: &TenantContext) -> Result<AttributeSchema, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.schema_in(uow.as_mut()).await
    }

    /// The tenant's schema, in the caller's unit of work.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn schema_in(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<AttributeSchema, DomainError> {
        Ok(AttributeSchema::new(self.schema.all(uow).await?))
    }

    /// The page of the tenant's attributes a list's query asks for
    /// ([`CUSTOM_ATTRIBUTES`](crate::api::CUSTOM_ATTRIBUTES)). A tenant has
    /// at most 50, so the page is selected from the whole schema.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn find(
        &self,
        tenant: &TenantContext,
        query: &ListQuery,
    ) -> Result<Page<AttributeDefinition>, DomainError> {
        let schema = self.schema(tenant).await?;
        Ok(query.select(
            schema.definitions().to_vec(),
            attribute_value,
            attribute_matches,
            attribute_named,
            |definition| definition.name().to_owned(),
        ))
    }

    /// Removes an attribute, with every person's value of it.
    ///
    /// # Errors
    ///
    /// `NotFound` with `identity.attribute_not_found`.
    pub async fn remove(
        &self,
        tenant: &TenantContext,
        name: &str,
        caller: Caller,
    ) -> Result<u64, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.schema.lock(uow.as_mut()).await?;
        if !self.schema.remove(uow.as_mut(), name).await? {
            return Err(not_found());
        }
        let now = self.clock.now();
        let values_removed = self.users.remove_attribute(uow.as_mut(), name, now).await?;
        let event = AttributeEvent::Removed {
            name: name.to_owned(),
            values_removed,
        };
        record(uow.as_mut(), self.clock.as_ref(), &caller, &event)?;
        uow.commit().await?;
        Ok(values_removed)
    }

    /// Changes a person's values, as `change` says who does.
    ///
    /// # Errors
    ///
    /// `identity.attribute_unknown`, `identity.attribute_invalid`,
    /// `identity.attribute_required`, `identity.attribute_not_editable`,
    /// `identity.workload_attributes_refused`, and what changing a user
    /// refuses.
    pub async fn change(
        &self,
        tenant: &TenantContext,
        user: UserId,
        change: AttributeChange,
        caller: Caller,
    ) -> Result<User, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let schema = AttributeSchema::new(self.schema.all_for_values(uow.as_mut()).await?);
        let now = self.clock.now();
        let user = self
            .identity
            .change_in(uow.as_mut(), user, caller, |user| {
                let current = &user.snapshot().attributes;
                let values = match &change {
                    AttributeChange::Administrator(given) => {
                        schema.replaced_by_administrator(given)?
                    }
                    AttributeChange::Person(given) => schema.replaced_by_person(current, given)?,
                    AttributeChange::Operator(changes) => {
                        let values = schema.changed_by_text(current, changes)?;
                        schema.check_required(&values)?;
                        values
                    }
                };
                Ok(user.change_attributes(values, now)?.into_iter().collect())
            })
            .await?;
        uow.commit().await?;
        Ok(user)
    }

    /// Sets and clears the values SCIM's enterprise extension gives, in the
    /// caller's unit of work: each attribute of the extension that a
    /// definition names, read by its type, strictly. The others are kept,
    /// and an attribute of the extension no definition names is passed
    /// over.
    ///
    /// # Errors
    ///
    /// `identity.attribute_invalid`, naming the attribute, with the
    /// extension's attribute in the message.
    pub async fn change_by_scim_in(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        enterprise: &[(&str, Option<String>)],
        caller: Caller,
    ) -> Result<User, DomainError> {
        let schema = AttributeSchema::new(self.schema.all_for_values(uow).await?);
        let changes: Vec<(String, Option<String>)> = enterprise
            .iter()
            .filter_map(|(scim, text)| {
                schema
                    .by_scim_attribute(scim)
                    .map(|definition| (definition.name().to_owned(), text.clone()))
            })
            .collect();
        let now = self.clock.now();
        self.identity
            .change_in(uow, user, caller, |user| {
                if changes.is_empty() {
                    return Ok(Vec::new());
                }
                let values = schema
                    .changed_by_text(&user.snapshot().attributes, &changes)
                    .map_err(|error| scim_refusal(&schema, error))?;
                Ok(user.change_attributes(values, now)?.into_iter().collect())
            })
            .await
    }

    /// Gives a person what an identity provider said of them, leniently, in
    /// the caller's unit of work: for the first sign-in, which creates the
    /// person.
    ///
    /// # Errors
    ///
    /// What changing a user refuses.
    pub async fn give_from_provider_in(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        given: &BTreeMap<String, Value>,
        caller: Caller,
    ) -> Result<User, DomainError> {
        let schema = AttributeSchema::new(self.schema.all_for_values(uow).await?);
        let now = self.clock.now();
        self.identity
            .change_in(uow, user, caller, |user| {
                if given.is_empty() {
                    return Ok(Vec::new());
                }
                let values = schema.given_by_provider(&user.snapshot().attributes, given);
                Ok(user.change_attributes(values, now)?.into_iter().collect())
            })
            .await
    }

    /// Brings a person's values up to date with what an identity provider
    /// said at a sign-in after the first, leniently, in the caller's unit
    /// of work: `provider_wins` are replaced or removed, `person_wins`
    /// filled only when empty
    /// ([`AttributeSchema::synchronized_by_provider`]).
    ///
    /// # Errors
    ///
    /// What changing a user refuses.
    pub async fn synchronize_from_provider_in(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        given: &BTreeMap<String, Value>,
        (provider_wins, person_wins): (&BTreeSet<String>, &BTreeSet<String>),
        caller: Caller,
    ) -> Result<Synchronized, DomainError> {
        if provider_wins.is_empty() && person_wins.is_empty() {
            let user = self.identity.get_in(uow, user).await?;
            return Ok(Synchronized {
                user,
                changed: 0,
                left_out: 0,
            });
        }
        let schema = AttributeSchema::new(self.schema.all_for_values(uow).await?);
        let now = self.clock.now();
        let mut counted = (0, 0);
        let user = self
            .identity
            .change_in(uow, user, caller, |user| {
                let (values, changed, left_out) = schema.synchronized_by_provider(
                    &user.snapshot().attributes,
                    given,
                    provider_wins,
                    person_wins,
                );
                counted = (changed, left_out);
                Ok(user.change_attributes(values, now)?.into_iter().collect())
            })
            .await?;
        Ok(Synchronized {
            user,
            changed: counted.0,
            left_out: counted.1,
        })
    }
}

/// What [`AttributeService::synchronize_from_provider_in`] changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Synchronized {
    /// The person as they are now.
    pub user: User,
    /// How many attributes changed.
    pub changed: u32,
    /// How many values were left out because they break their attribute.
    pub left_out: u32,
}

/// A refusal of SCIM's value, saying which attribute of the extension gave
/// it.
fn scim_refusal(schema: &AttributeSchema, error: DomainError) -> DomainError {
    let Some(name) = error.detail().map(str::to_owned) else {
        return error;
    };
    let scim = schema
        .get(&name)
        .and_then(|definition| definition.settings().scim_attribute.clone())
        .unwrap_or_default();
    DomainError::invalid(
        error.code().to_owned(),
        format!("{name} holds a value its attribute does not take, given through {scim}"),
    )
    .with_detail(name)
}

/// The definition as stored: one version higher when it was replaced.
fn as_stored(
    definition: &AttributeDefinition,
    defined: Defined,
) -> crate::domain::attribute::AttributeDefinitionSnapshot {
    let mut state = definition.snapshot().clone();
    if defined == Defined::Replaced {
        state.version += 1;
    }
    state
}

fn record(
    uow: &mut dyn UnitOfWork,
    clock: &dyn Clock,
    caller: &Caller,
    event: &AttributeEvent,
) -> Result<(), DomainError> {
    let metadata = EventMetadata::new(
        uow.tenant().tenant_id(),
        caller.actor,
        caller.correlation_id,
        clock,
    );
    uow.record_event(EventEnvelope::new(metadata, event)?);
    Ok(())
}
