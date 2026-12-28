//! The commands for the issuers of assertions a tenant trusts for the JWT
//! bearer grant.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "The command-line
//! tool". The use cases are the OAuth context's own, so an issuer the
//! administration interface refuses is refused here with the same code.

use crate::{caller, existing};
use clap::Subcommand;
use hodor_adapters_http::{GuardedHttpClient, OutboundPolicy};
use hodor_adapters_postgres::{
    Database, PgAssertionIssuerStore, PgClientStore, PgLinkStore, PgProviderStore,
    PgTenantDirectory, PgTenantRepository, PgUserRepository,
};
use hodor_federation::api::{LinkStore, ProviderId, ProviderStore, Subject};
use hodor_identity::api::{IdentityService, User, UserKind, UserStatus};
use hodor_kernel::{DomainError, ErrorKind, SystemClock, TenantContext, UnitOfWorkFactory, UserId};
use hodor_oauth::api::{
    AssertionIssuer, AssertionIssuerId, AssertionIssuerPorts, AssertionIssuerService,
    AssertionIssuerSettings, AssertionSubject, AssertionSubjects, BindingForm, FoundSubject,
    IssuerKeys, LinkedProviderId, SubjectRuleForm, assertion_issuer_not_found,
};
use hodor_tenant::api::TenantService;
use std::sync::Arc;

#[derive(Subcommand)]
#[allow(
    clippy::large_enum_variant,
    reason = "a command is read once from the command line; its size does not matter"
)]
pub(crate) enum AssertionIssuerCommand {
    /// Name an issuer of assertions: its keys or its key set address, the
    /// clients that may present its assertions, its scopes and how its
    /// `sub` is mapped.
    Add {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The text an assertion's `iss` must hold, compared exactly.
        #[arg(long)]
        issuer: String,
        /// For administrators, 1 to 100 characters.
        #[arg(long)]
        name: String,
        /// A public key of the issuer, as a JSON Web Key with a `kid`.
        /// Once per key; never with `--jwks-uri`.
        #[arg(long = "key")]
        keys: Vec<String>,
        /// The address where the issuer publishes its keys; never with
        /// `--key`.
        #[arg(long)]
        jwks_uri: Option<String>,
        /// `ES256`, `RS256` or `PS256`, once per algorithm; all three when
        /// none is given.
        #[arg(long = "algorithm")]
        algorithms: Vec<String>,
        /// A confidential client without a principal that may present the
        /// issuer's assertions, once per client.
        #[arg(long = "client", required = true)]
        clients: Vec<String>,
        /// A scope a token of the issuer's assertions may carry, once per
        /// scope.
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,
        /// How long one of its assertions may live, from `iat` to `exp`:
        /// 60 to 3600 seconds; 300 when not given.
        #[arg(long)]
        most_lifetime_seconds: Option<i64>,
        /// `user_id`, `linked_identity` or `workload_bindings`.
        #[arg(long)]
        subject_rule: String,
        /// The identity provider of `linked_identity`.
        #[arg(long)]
        identity_provider: Option<String>,
        /// A binding of `workload_bindings`, `<subject>=<workload
        /// identifier>`, once per binding.
        #[arg(long = "binding")]
        bindings: Vec<String>,
    },
    /// List the issuers the tenant trusts, newest first.
    List {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
    },
    /// Remove an issuer: its assertions are refused from then on, and the
    /// tokens issued for them stop at once.
    Remove {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The issuer's identifier.
        #[arg(long)]
        id: String,
    },
}

/// [`AssertionSubjects`] over the identity and federation contexts, as the
/// server answers it: the command checks that a subject rule's identity
/// provider and workloads are the tenant's.
#[derive(Clone)]
struct Subjects {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    identity: IdentityService,
    providers: Arc<dyn ProviderStore>,
    links: Arc<dyn LinkStore>,
}

impl Subjects {
    async fn user(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<Option<User>, DomainError> {
        match self.identity.get(tenant, user).await {
            Ok(found) if found.status() == UserStatus::Deleted => Ok(None),
            Ok(found) => Ok(Some(found)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
}

#[async_trait::async_trait]
impl AssertionSubjects for Subjects {
    async fn person(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<Option<FoundSubject>, DomainError> {
        Ok(self
            .user(tenant, user)
            .await?
            .filter(|found| found.kind() == UserKind::Human)
            .map(|found| FoundSubject {
                subject: AssertionSubject::Person(found.id()),
                may_act: found.may_sign_in(),
            }))
    }

    async fn linked_person(
        &self,
        tenant: &TenantContext,
        provider: LinkedProviderId,
        subject: &str,
    ) -> Result<Option<FoundSubject>, DomainError> {
        let Ok(subject) = Subject::parse(subject) else {
            return Ok(None);
        };
        let provider = ProviderId::from_uuid(provider.as_uuid());
        let mut uow = self.units_of_work.begin(tenant).await?;
        if !self
            .providers
            .get(uow.as_mut(), provider)
            .await?
            .is_some_and(|found| found.is_enabled())
        {
            return Ok(None);
        }
        let link = self.links.find(uow.as_mut(), provider, &subject).await?;
        drop(uow);
        match link {
            Some(link) if link.subject.expose() == subject.expose() => {
                self.person(tenant, link.user_id).await
            }
            _ => Ok(None),
        }
    }

    async fn workload(
        &self,
        tenant: &TenantContext,
        workload: UserId,
    ) -> Result<Option<FoundSubject>, DomainError> {
        Ok(self
            .user(tenant, workload)
            .await?
            .filter(|found| found.kind().is_workload())
            .map(|found| FoundSubject {
                subject: AssertionSubject::Workload {
                    id: found.id(),
                    kind: found.kind().as_str(),
                },
                may_act: found.is_workload_that_may_act(),
            }))
    }

    async fn identity_provider(
        &self,
        tenant: &TenantContext,
        provider: LinkedProviderId,
    ) -> Result<bool, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        Ok(self
            .providers
            .get(uow.as_mut(), ProviderId::from_uuid(provider.as_uuid()))
            .await?
            .is_some())
    }
}

/// One line of `list`.
fn line(issuer: &AssertionIssuer) -> String {
    let state = issuer.snapshot();
    let keys = match &state.keys {
        IssuerKeys::Kept(keys) => format!("keys {}", keys.len()),
        IssuerKeys::Address(address) => format!("jwks-uri {address}"),
    };
    format!(
        "{} {} {keys} {} {}",
        state.id,
        state.issuer,
        state.subject_rule.as_str(),
        state.name
    )
}

/// The bindings of `--binding`, each `<subject>=<workload identifier>`;
/// the workload is after the last `=`, since a subject may hold one.
fn bindings_of(given: &[String]) -> Result<Option<Vec<BindingForm>>, DomainError> {
    if given.is_empty() {
        return Ok(None);
    }
    given
        .iter()
        .map(|binding| {
            binding
                .rsplit_once('=')
                .map(|(subject, workload)| BindingForm {
                    subject: subject.to_owned(),
                    workload_id: workload.to_owned(),
                })
                .ok_or_else(|| {
                    DomainError::invalid(
                        "oauth.assertion_issuer_subject_invalid",
                        "a binding is `<subject>=<workload identifier>`",
                    )
                })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// Runs one command against the tenant it names. `public_url` forms the
/// tenant's own issuer, which is never named; `development_hosts` are the
/// hosts a key set address may name over plain HTTP, as the server has
/// them.
pub(crate) async fn run(
    database: &Database,
    command: AssertionIssuerCommand,
    public_url: &str,
    development_hosts: &[String],
) -> Result<String, DomainError> {
    let slug = match &command {
        AssertionIssuerCommand::Add { tenant, .. }
        | AssertionIssuerCommand::List { tenant }
        | AssertionIssuerCommand::Remove { tenant, .. } => tenant.clone(),
    };
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let tenants = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        clock.clone(),
    );
    // The command-line tool is one of the places allowed to establish a
    // tenant context: the operator names the tenant.
    let tenant = TenantContext::assume(existing(&tenants, &slug).await?.tenant_id);
    let subjects = Subjects {
        units_of_work: units(),
        identity: IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone()),
        providers: Arc::new(PgProviderStore),
        links: Arc::new(PgLinkStore),
    };
    // A key set address is checked by the guarded outbound client, with
    // the development exception the server has; nothing is fetched here.
    let service = AssertionIssuerService::new(AssertionIssuerPorts {
        units_of_work: units(),
        issuers: Arc::new(PgAssertionIssuerStore),
        clients: Arc::new(PgClientStore),
        subjects: Arc::new(subjects),
        destinations: Some(Arc::new(GuardedHttpClient::new(OutboundPolicy {
            development_hosts: development_hosts
                .iter()
                .map(|host| host.trim().to_owned())
                .filter(|host| !host.is_empty())
                .collect(),
            ..OutboundPolicy::default()
        })?)),
        clock,
    });
    match command {
        AssertionIssuerCommand::Add {
            issuer,
            name,
            keys,
            jwks_uri,
            algorithms,
            clients,
            scopes,
            most_lifetime_seconds,
            subject_rule,
            identity_provider,
            bindings,
            ..
        } => {
            let settings = AssertionIssuerSettings {
                name,
                keys,
                jwks_uri,
                algorithms: (!algorithms.is_empty()).then_some(algorithms),
                client_ids: clients,
                scopes,
                max_lifetime_seconds: most_lifetime_seconds,
                subject_rule: SubjectRuleForm {
                    kind: subject_rule,
                    identity_provider_id: identity_provider,
                    bindings: bindings_of(&bindings)?,
                },
            };
            let own = format!("{}/tenants/{slug}", public_url.trim_end_matches('/'));
            let added = service
                .add(&tenant, &own, &issuer, &settings, caller())
                .await?;
            Ok(format!("issuer {}", added.id()))
        }
        AssertionIssuerCommand::List { .. } => Ok(service
            .issuers(&tenant)
            .await?
            .iter()
            .map(line)
            .collect::<Vec<_>>()
            .join("\n")),
        AssertionIssuerCommand::Remove { id, .. } => {
            let id: AssertionIssuerId = id.parse().map_err(|_| assertion_issuer_not_found())?;
            service.remove(&tenant, id, caller()).await?;
            Ok(format!("removed {id}"))
        }
    }
}
