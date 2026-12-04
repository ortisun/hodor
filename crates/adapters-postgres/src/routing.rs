//! PostgreSQL storage of the routing rules of the federation context, and
//! the tenant's own verified domains they read.
//!
//! See `docs/architecture/contexts/federation.md`, "Routing and home realm
//! discovery" and "`federation.routing_rule`".

use crate::uow::{connection, database_error};
use hodor_federation::api::{
    NetworkRange, ProviderId, RoutedDomain, RoutingRule, RoutingRuleId, RoutingRuleParts,
    RoutingRuleSnapshot, RoutingRuleStore, VerifiedDomains, routing_rule_modified_concurrently,
};
use hodor_kernel::{DomainError, UnitOfWork};
use sqlx::Row as _;
use sqlx::postgres::PgRow;
use sqlx::types::Uuid;

fn unreadable(what: &str) -> DomainError {
    DomainError::internal(
        "federation.stored_data_invalid",
        format!("a stored routing rule could not be read: {what}"),
    )
}

fn rule_from(row: &PgRow) -> Result<RoutingRule, DomainError> {
    let get = |e: sqlx::Error| database_error(&e);
    let priority: i32 = row.try_get("priority").map_err(get)?;
    let version: i32 = row.try_get("version").map_err(get)?;
    let domains: Vec<String> = row.try_get("domains").map_err(get)?;
    let networks: Vec<String> = row.try_get("networks").map_err(get)?;
    let providers: Vec<Uuid> = row.try_get("provider_ids").map_err(get)?;
    Ok(RoutingRule::from_snapshot(RoutingRuleSnapshot {
        id: RoutingRuleId::from_uuid(row.try_get("id").map_err(get)?),
        parts: RoutingRuleParts {
            name: row.try_get("name").map_err(get)?,
            priority: u16::try_from(priority).map_err(|_| unreadable("priority"))?,
            application_id: row.try_get("application_id").map_err(get)?,
            domains: domains
                .iter()
                .map(|domain| RoutedDomain::from_stored(domain))
                .collect::<Result<_, _>>()?,
            networks: networks
                .iter()
                .map(|network| NetworkRange::from_stored(network))
                .collect::<Result<_, _>>()?,
            providers: providers.into_iter().map(ProviderId::from_uuid).collect(),
            own_ways: row.try_get("own_ways").map_err(get)?,
        },
        created_at: row.try_get("created_at").map_err(get)?,
        updated_at: row.try_get("updated_at").map_err(get)?,
        version: u32::try_from(version).map_err(|_| unreadable("version"))?,
    }))
}

fn domains_of(parts: &RoutingRuleParts) -> Vec<String> {
    parts
        .domains
        .iter()
        .map(|domain| domain.as_str().to_owned())
        .collect()
}

fn networks_of(parts: &RoutingRuleParts) -> Vec<String> {
    parts.networks.iter().map(ToString::to_string).collect()
}

fn providers_of(parts: &RoutingRuleParts) -> Vec<Uuid> {
    parts.providers.iter().map(ProviderId::as_uuid).collect()
}

/// [`RoutingRuleStore`] on `federation.routing_rule`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgRoutingRuleStore;

#[async_trait::async_trait]
impl RoutingRuleStore for PgRoutingRuleStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        rule: &RoutingRule,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = rule.snapshot();
        let version = i32::try_from(state.version).map_err(|_| unreadable("version"))?;
        sqlx::query(
            "INSERT INTO federation.routing_rule
                 (tenant_id, id, name, priority, application_id, domains, networks,
                  provider_ids, own_ways, created_at, updated_at, version)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(&state.parts.name)
        .bind(i32::from(state.parts.priority))
        .bind(state.parts.application_id)
        .bind(domains_of(&state.parts))
        .bind(networks_of(&state.parts))
        .bind(providers_of(&state.parts))
        .bind(state.parts.own_ways)
        .bind(state.created_at)
        .bind(state.updated_at)
        .bind(version)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        rule: &RoutingRule,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = rule.snapshot();
        let version = i32::try_from(state.version).map_err(|_| unreadable("version"))?;
        let updated = sqlx::query(
            "UPDATE federation.routing_rule
             SET name = $3, priority = $4, application_id = $5, domains = $6, networks = $7,
                 provider_ids = $8, own_ways = $9, updated_at = $10, version = version + 1
             WHERE tenant_id = $1 AND id = $2 AND version = $11",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(&state.parts.name)
        .bind(i32::from(state.parts.priority))
        .bind(state.parts.application_id)
        .bind(domains_of(&state.parts))
        .bind(networks_of(&state.parts))
        .bind(providers_of(&state.parts))
        .bind(state.parts.own_ways)
        .bind(state.updated_at)
        .bind(version)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        if updated.rows_affected() == 1 {
            Ok(())
        } else {
            Err(routing_rule_modified_concurrently())
        }
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: RoutingRuleId,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let removed =
            sqlx::query("DELETE FROM federation.routing_rule WHERE tenant_id = $1 AND id = $2")
                .bind(tenant.as_uuid())
                .bind(id.as_uuid())
                .execute(connection(uow)?)
                .await
                .map_err(|e| database_error(&e))?;
        Ok(removed.rows_affected() == 1)
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: RoutingRuleId,
    ) -> Result<Option<RoutingRule>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "SELECT id, name, priority, application_id, domains, networks, provider_ids,
                    own_ways, created_at, updated_at, version
             FROM federation.routing_rule WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .as_ref()
        .map(rule_from)
        .transpose()
    }

    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<RoutingRule>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "SELECT id, name, priority, application_id, domains, networks, provider_ids,
                    own_ways, created_at, updated_at, version
             FROM federation.routing_rule WHERE tenant_id = $1
             ORDER BY priority, created_at, id",
        )
        .bind(tenant.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .iter()
        .map(rule_from)
        .collect()
    }
}

/// [`VerifiedDomains`] on `platform.verified_domain`, which the tenant
/// context's trigger keeps, read under the tenant of the unit of work
/// alone: a domain another tenant holds is answered as one nobody holds.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgVerifiedDomains;

#[async_trait::async_trait]
impl VerifiedDomains for PgVerifiedDomains {
    async fn holds(&self, uow: &mut dyn UnitOfWork, name: &str) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let (held,): (bool,) = sqlx::query_as(
            "SELECT EXISTS (
                 SELECT 1 FROM platform.verified_domain WHERE name = $1 AND tenant_id = $2
             )",
        )
        .bind(name)
        .bind(tenant.as_uuid())
        .fetch_one(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(held)
    }
}
