//! The routing rules of a tenant, from the command line: `hodor-cli
//! routing list`, `add`, `change` and `remove`. Specified in
//! `docs/architecture/contexts/federation.md`, "Command-line tool", and
//! Decision 0125. The use cases are the federation context's own, so a
//! value the administration interface refuses is refused here with the
//! same code.

use crate::{OnOffArg, caller, existing, on_off};
use clap::{Args, Subcommand};
use hodor_adapters_postgres::{
    Database, PgProviderStore, PgRoutingRuleStore, PgTenantDirectory, PgTenantRepository,
    PgVerifiedDomains,
};
use hodor_federation::api::{
    NamedRoutingRule, RoutingPorts, RoutingRuleId, RoutingRuleInput, RoutingService,
};
use hodor_kernel::{DomainError, SystemClock, TenantContext};
use hodor_oauth::api::ApplicationId;
use hodor_tenant::api::TenantService;
use std::sync::Arc;

#[derive(Subcommand)]
pub(crate) enum RoutingCommand {
    /// List the tenant's rules, by priority, then oldest first.
    List {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
    },
    /// Add a rule.
    Add {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        #[command(flatten)]
        rule: RuleArguments,
    },
    /// Replace a rule: what is not given is empty, or off.
    Change {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The rule's identifier.
        #[arg(long)]
        rule: RoutingRuleId,
        #[command(flatten)]
        parts: RuleArguments,
    },
    /// Remove a rule.
    Remove {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The rule's identifier.
        #[arg(long)]
        rule: RoutingRuleId,
    },
}

/// The parts of a rule, as `add` and `change` take them.
#[derive(Args)]
pub(crate) struct RuleArguments {
    /// What administrators read, 1 to 64 characters.
    #[arg(long)]
    name: String,
    /// 1 to 1000; lower is tried first. 100 unless given.
    #[arg(long)]
    priority: Option<i64>,
    /// The application whose sign-ins the rule applies to; every sign-in
    /// of the tenant unless given.
    #[arg(long)]
    application: Option<ApplicationId>,
    /// A domain of the addresses it routes. May be given several times.
    #[arg(long = "domain")]
    domains: Vec<String>,
    /// A range of addresses, as CIDR, the sign-ins it applies to come from.
    /// May be given several times.
    #[arg(long = "network")]
    networks: Vec<String>,
    /// The alias of a provider to offer, in order. May be given several
    /// times.
    #[arg(long = "provider")]
    providers: Vec<String>,
    /// Whether Hodor's own ways are allowed: a password, a passkey, a code
    /// or a link by email. Off unless given.
    #[arg(long, value_enum)]
    own_ways: Option<OnOffArg>,
}

impl From<RuleArguments> for RoutingRuleInput {
    fn from(given: RuleArguments) -> Self {
        Self {
            name: given.name,
            priority: given.priority,
            application_id: given.application.map(|application| application.as_uuid()),
            domains: given.domains,
            networks: given.networks,
            providers: given.providers,
            own_ways: given.own_ways.is_some_and(OnOffArg::is_on),
        }
    }
}

/// `values` separated by commas, or `-` when there is none.
fn listed(values: Vec<String>) -> String {
    if values.is_empty() {
        "-".to_owned()
    } else {
        values.join(",")
    }
}

/// `<id> <priority> <name>`, then a line for each of its parts.
fn line(named: &NamedRoutingRule) -> String {
    let state = named.rule.snapshot();
    let parts = &state.parts;
    format!(
        "{} {} {}\napplication {}\ndomains {}\nnetworks {}\nproviders {}\nown-ways {}",
        state.id,
        parts.priority,
        parts.name,
        parts
            .application_id
            .map_or_else(|| "-".to_owned(), |application| application.to_string()),
        listed(
            parts
                .domains
                .iter()
                .map(|domain| domain.as_str().to_owned())
                .collect()
        ),
        listed(parts.networks.iter().map(ToString::to_string).collect()),
        listed(named.providers.clone()),
        on_off(parts.own_ways),
    )
}

/// Runs one command against the tenant it names.
pub(crate) async fn run(
    database: &Database,
    command: RoutingCommand,
) -> Result<String, DomainError> {
    let tenant = match &command {
        RoutingCommand::List { tenant }
        | RoutingCommand::Add { tenant, .. }
        | RoutingCommand::Change { tenant, .. }
        | RoutingCommand::Remove { tenant, .. } => tenant.clone(),
    };
    let tenants = TenantService::new(
        Arc::new(database.clone()),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        Arc::new(SystemClock),
    );
    let context = TenantContext::assume(existing(&tenants, &tenant).await?.tenant_id);
    let routing = RoutingService::new(RoutingPorts {
        units_of_work: Arc::new(database.clone()),
        rules: Arc::new(PgRoutingRuleStore),
        providers: Arc::new(PgProviderStore),
        verified: Arc::new(PgVerifiedDomains),
        clock: Arc::new(SystemClock),
    });
    match command {
        RoutingCommand::List { .. } => Ok(routing
            .list(&context)
            .await?
            .iter()
            .map(line)
            .collect::<Vec<_>>()
            .join("\n")),
        RoutingCommand::Add { rule, .. } => routing
            .create(&context, &rule.into(), caller())
            .await
            .map(|added| line(&added)),
        RoutingCommand::Change { rule, parts, .. } => routing
            .replace(&context, rule, &parts.into(), caller())
            .await
            .map(|replaced| line(&replaced)),
        RoutingCommand::Remove { rule, .. } => {
            routing.remove(&context, rule, caller()).await?;
            Ok(format!("{rule} removed"))
        }
    }
}
