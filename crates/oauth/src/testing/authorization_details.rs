//! Types of authorization details kept in memory, and the contract every
//! store of them passes.

use super::{InMemoryClients, InMemoryResourceServers, lock, modified};
use crate::api::{
    Application, ApplicationId, ApplicationSettings, ApplicationStore, Audience,
    AuthorizationDetailsType, AuthorizationDetailsTypeId, AuthorizationDetailsTypeSettings,
    AuthorizationDetailsTypeSnapshot, AuthorizationDetailsTypeStore, Client, ClientSecret,
    ClientSettings, ClientSnapshot, ClientStore, ClientType, GrantType, LanguageDisplay,
    ResourceServer, ResourceServerId, ResourceServerSettings, ResourceServerStore, TypeDisplay,
};
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{
    DomainError, TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use time::Duration;

/// Types of authorization details kept in memory. They know the resource
/// servers they belong to and the clients that may ask for them, as the
/// database knows its references.
#[derive(Debug, Clone)]
pub struct InMemoryAuthorizationDetailsTypes {
    resource_servers: InMemoryResourceServers,
    clients: InMemoryClients,
    rows: Arc<Mutex<BTreeMap<(TenantId, AuthorizationDetailsTypeId), AuthorizationDetailsType>>>,
}

impl InMemoryAuthorizationDetailsTypes {
    /// Types of the resource servers in `resource_servers`, which removing
    /// a type takes from the clients in `clients`.
    #[must_use]
    pub fn new(resource_servers: &InMemoryResourceServers, clients: &InMemoryClients) -> Self {
        Self {
            resource_servers: resource_servers.clone(),
            clients: clients.clone(),
            rows: Arc::default(),
        }
    }

    fn of_tenant(&self, tenant: TenantId) -> Vec<AuthorizationDetailsType> {
        let mut found: Vec<AuthorizationDetailsType> = lock(&self.rows)
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, kind)| kind.clone())
            .collect();
        found.sort_by(|a, b| a.type_name().cmp(b.type_name()));
        found
    }
}

#[async_trait::async_trait]
impl AuthorizationDetailsTypeStore for InMemoryAuthorizationDetailsTypes {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        kind: &AuthorizationDetailsType,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        if !lock(&self.resource_servers.rows).contains_key(&(tenant, kind.resource_server_id())) {
            return Err(DomainError::not_found(
                "oauth.resource_server_not_found",
                "there is no such resource server",
            ));
        }
        let mut rows = lock(&self.rows);
        if rows
            .iter()
            .any(|((owner, _), other)| *owner == tenant && other.type_name() == kind.type_name())
        {
            return Err(DomainError::conflict(
                "oauth.authorization_details_type_taken",
                "this tenant already has a type of authorization details with this type",
            ));
        }
        rows.insert((tenant, kind.id()), kind.clone());
        Ok(())
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        kind: &AuthorizationDetailsType,
    ) -> Result<(), DomainError> {
        let key = (uow.tenant().tenant_id(), kind.id());
        let mut rows = lock(&self.rows);
        let version = kind.snapshot().version;
        match rows.get(&key) {
            Some(stored) if stored.snapshot().version == version => {
                rows.insert(
                    key,
                    AuthorizationDetailsType::from_snapshot(AuthorizationDetailsTypeSnapshot {
                        version: version + 1,
                        ..kind.snapshot().clone()
                    }),
                );
                Ok(())
            }
            _ => Err(modified(
                "oauth.authorization_details_type_modified_concurrently",
            )),
        }
    }

    async fn delete(
        &self,
        uow: &mut dyn UnitOfWork,
        kind: &AuthorizationDetailsType,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let key = (tenant, kind.id());
        {
            let mut rows = lock(&self.rows);
            match rows.get(&key) {
                Some(stored) if stored.snapshot().version == kind.snapshot().version => {
                    rows.remove(&key);
                }
                _ => return Ok(false),
            }
        }
        let mut clients = lock(&self.clients.rows);
        for ((owner, _), client) in clients.iter_mut() {
            if *owner != tenant {
                continue;
            }
            let state = client.snapshot();
            if state
                .settings
                .authorization_details_types
                .iter()
                .any(|name| name == kind.type_name())
            {
                let mut changed: ClientSnapshot = state.clone();
                changed
                    .settings
                    .authorization_details_types
                    .retain(|name| name != kind.type_name());
                changed.version += 1;
                *client = Client::from_snapshot(changed);
            }
        }
        Ok(true)
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuthorizationDetailsTypeId,
    ) -> Result<Option<AuthorizationDetailsType>, DomainError> {
        Ok(lock(&self.rows)
            .get(&(uow.tenant().tenant_id(), id))
            .cloned())
    }

    async fn list_for(
        &self,
        uow: &mut dyn UnitOfWork,
        resource_server: ResourceServerId,
    ) -> Result<Vec<AuthorizationDetailsType>, DomainError> {
        Ok(self
            .of_tenant(uow.tenant().tenant_id())
            .into_iter()
            .filter(|kind| kind.resource_server_id() == resource_server)
            .collect())
    }

    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<AuthorizationDetailsType>, DomainError> {
        Ok(self.of_tenant(uow.tenant().tenant_id()))
    }
}

/// Details a contract writes and reads back, member for member.
pub(crate) fn a_payment() -> crate::api::AuthorizationDetails {
    crate::api::AuthorizationDetails::from_checked(vec![serde_json::json!({
        "type": "payment_initiation",
        "instructedAmount": {"currency": "EUR", "amount": "123.50"},
        "creditorName": "Merchant A",
        "remittance": ["invoice 1", "invoice 2"],
    })])
}

/// The ports of the contract of types of authorization details.
#[derive(Clone, Copy)]
pub struct AuthorizationDetailsTypeStorePorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// Where the applications of the resource servers are stored.
    pub applications: &'a dyn ApplicationStore,
    /// Where the clients that may ask for the types are stored.
    pub clients: &'a dyn ClientStore,
    /// Where the resource servers the types belong to are stored.
    pub resource_servers: &'a dyn ResourceServerStore,
    /// The store under test.
    pub types: &'a dyn AuthorizationDetailsTypeStore,
}

impl std::fmt::Debug for AuthorizationDetailsTypeStorePorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizationDetailsTypeStorePorts")
            .finish_non_exhaustive()
    }
}

/// A moment whole to the microsecond, as PostgreSQL keeps it.
fn moment() -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::days(20_000)
}

fn display(name: &str) -> TypeDisplay {
    TypeDisplay::new(BTreeMap::from([
        (
            "en".to_owned(),
            LanguageDisplay {
                name: name.to_owned(),
                summary: "Pay {/amount} {/currency}".to_owned(),
            },
        ),
        (
            "pt-BR".to_owned(),
            LanguageDisplay {
                name: format!("{name} em português"),
                summary: "Pagar {/amount} {/currency}".to_owned(),
            },
        ),
    ]))
}

fn settings(name: &str, most: u32) -> AuthorizationDetailsTypeSettings {
    AuthorizationDetailsTypeSettings {
        display: display(name),
        schema: serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["amount"],
            "properties": {
                "amount": { "type": "string", "pattern": "^[0-9]+\\.[0-9]{2}$", "maxLength": most },
                "currency": { "enum": ["EUR", "USD"] },
                "note": { "type": "string", "description": "Kept as given: ação, 支付" }
            }
        }),
    }
}

/// A type of `server` named `type_name`.
fn a_type(server: &ResourceServer, type_name: &str) -> AuthorizationDetailsType {
    AuthorizationDetailsType::create(server.id(), type_name, settings("Payment", 15), moment())
        .expect("a valid type")
}

/// An application and its resource server, stored in `tenant`.
async fn a_server(
    ports: AuthorizationDetailsTypeStorePorts<'_>,
    tenant: &TenantContext,
    audience: &str,
) -> ResourceServer {
    let application = Application::create(
        ApplicationSettings {
            name: "Payments".to_owned(),
            first_party: false,
        },
        moment(),
    )
    .expect("application");
    let server = ResourceServer::create(
        application.id(),
        Audience::parse(audience).expect("audience"),
        ResourceServerSettings {
            name: "Payments interface".to_owned(),
            scopes: Vec::new(),
        },
        moment(),
    )
    .expect("resource server");
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .applications
        .insert(uow.as_mut(), &application)
        .await
        .expect("application");
    ports
        .resource_servers
        .insert(uow.as_mut(), &server)
        .await
        .expect("resource server");
    uow.commit().await.expect("commit");
    server
}

/// A client of the application of `server` that may ask for `types`.
async fn a_client(
    ports: AuthorizationDetailsTypeStorePorts<'_>,
    tenant: &TenantContext,
    server: &ResourceServer,
    types: &[&str],
) -> Client {
    let mut settings = ClientSettings::new(
        "Shop",
        ClientType::Confidential,
        vec![GrantType::AuthorizationCode],
        vec!["https://shop.example.com/callback".to_owned()],
    );
    settings.authorization_details_types = types.iter().map(|name| (*name).to_owned()).collect();
    let client = Client::create(
        server.snapshot().application_id,
        ClientType::Confidential,
        settings,
        ClientSecret::DEFAULT_LIFETIME,
        moment(),
        &super::DistinctRandom,
        &FakeDigest,
    )
    .expect("client")
    .0;
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .clients
        .insert(uow.as_mut(), &client)
        .await
        .expect("client");
    uow.commit().await.expect("commit");
    client
}

async fn store(
    ports: AuthorizationDetailsTypeStorePorts<'_>,
    tenant: &TenantContext,
    kind: &AuthorizationDetailsType,
) -> Result<(), DomainError> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports.types.insert(uow.as_mut(), kind).await?;
    uow.commit().await.expect("commit");
    Ok(())
}

async fn read(
    ports: AuthorizationDetailsTypeStorePorts<'_>,
    tenant: &TenantContext,
    id: AuthorizationDetailsTypeId,
) -> Option<AuthorizationDetailsType> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports.types.get(uow.as_mut(), id).await.expect("get")
}

async fn names(
    ports: AuthorizationDetailsTypeStorePorts<'_>,
    tenant: &TenantContext,
    server: Option<&ResourceServer>,
) -> Vec<String> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    let found = match server {
        Some(server) => ports.types.list_for(uow.as_mut(), server.id()).await,
        None => ports.types.list(uow.as_mut()).await,
    };
    found
        .expect("list")
        .iter()
        .map(|kind| kind.type_name().to_owned())
        .collect()
}

/// Runs every rule a store of types of authorization details must obey.
/// Each case uses tenants of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when an implementation breaks a rule.
pub async fn run_authorization_details_type_contract(
    ports: AuthorizationDetailsTypeStorePorts<'_>,
) {
    a_type_is_stored_whole_and_found_by_its_identifier(ports).await;
    a_type_is_named_once_per_tenant_on_a_resource_server_of_it(ports).await;
    a_change_is_stored_only_at_the_version_it_was_read(ports).await;
    a_removed_type_leaves_every_client_of_its_tenant(ports).await;
    types_are_listed_in_the_order_of_their_type(ports).await;
    another_tenant_sees_and_changes_no_type(ports).await;
}

async fn a_type_is_stored_whole_and_found_by_its_identifier(
    ports: AuthorizationDetailsTypeStorePorts<'_>,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let server = a_server(ports, &tenant, "https://payments.example.com").await;
    let kind = a_type(&server, "https://scheme.example.org/payment");
    store(ports, &tenant, &kind).await.expect("stored");
    let found = read(ports, &tenant, kind.id()).await.expect("found");
    assert_eq!(found, kind, "stored whole");
    assert_eq!(found.snapshot().version, 0);
    assert_eq!(found.display(), &display("Payment"));
    assert_eq!(
        names(ports, &tenant, Some(&server)).await,
        ["https://scheme.example.org/payment"]
    );
    assert_eq!(
        names(ports, &tenant, None).await,
        ["https://scheme.example.org/payment"]
    );
    // Read back, it checks a detail as it did when it was made.
    assert_eq!(
        found.check(&serde_json::json!({
            "type": "https://scheme.example.org/payment",
            "amount": "45.00",
            "currency": "EUR",
        })),
        Ok(())
    );
    assert!(
        found
            .check(&serde_json::json!({
                "type": "https://scheme.example.org/payment",
                "amount": "45",
            }))
            .is_err()
    );
    assert_eq!(
        read(ports, &tenant, AuthorizationDetailsTypeId::generate()).await,
        None
    );
}

async fn a_type_is_named_once_per_tenant_on_a_resource_server_of_it(
    ports: AuthorizationDetailsTypeStorePorts<'_>,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let payments = a_server(ports, &tenant, "https://payments.example.com").await;
    let files = a_server(ports, &tenant, "https://files.example.com").await;
    store(ports, &tenant, &a_type(&payments, "payment_initiation"))
        .await
        .expect("stored");
    // The same type on another resource server of the tenant is taken.
    for server in [&payments, &files] {
        let refused = store(ports, &tenant, &a_type(server, "payment_initiation"))
            .await
            .expect_err("taken");
        assert_eq!(refused.code(), "oauth.authorization_details_type_taken");
    }
    // Compared byte for byte: another case is another type.
    store(ports, &tenant, &a_type(&files, "Payment_Initiation"))
        .await
        .expect("another type");
    // Another tenant may name it.
    let other = TenantContext::assume(TenantId::generate());
    let theirs = a_server(ports, &other, "https://payments.example.com").await;
    store(ports, &other, &a_type(&theirs, "payment_initiation"))
        .await
        .expect("another tenant's");
    // A resource server the tenant does not have takes no type, another
    // tenant's included.
    let unstored = ResourceServer::create(
        ApplicationId::generate(),
        Audience::parse("https://nowhere.example.com").expect("audience"),
        ResourceServerSettings {
            name: "Nowhere".to_owned(),
            scopes: Vec::new(),
        },
        moment(),
    )
    .expect("resource server");
    for server in [&unstored, &theirs] {
        let refused = store(ports, &tenant, &a_type(server, "orphan"))
            .await
            .expect_err("no such resource server");
        assert_eq!(refused.code(), "oauth.resource_server_not_found");
    }
    assert_eq!(
        names(ports, &tenant, None).await,
        ["Payment_Initiation", "payment_initiation"]
    );
}

async fn a_change_is_stored_only_at_the_version_it_was_read(
    ports: AuthorizationDetailsTypeStorePorts<'_>,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let server = a_server(ports, &tenant, "https://payments.example.com").await;
    let kind = a_type(&server, "payment_initiation");
    store(ports, &tenant, &kind).await.expect("stored");

    let (mut first, mut second) = (kind.clone(), kind.clone());
    let later = moment() + Duration::minutes(5);
    first
        .change(settings("Transfer", 20), later, &FakeDigest)
        .expect("valid")
        .expect("changed");
    second
        .change(settings("Remittance", 30), later, &FakeDigest)
        .expect("valid")
        .expect("changed");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    ports
        .types
        .update(uow.as_mut(), &first)
        .await
        .expect("stored at the version it was read");
    uow.commit().await.expect("commit");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    let refused = ports
        .types
        .update(uow.as_mut(), &second)
        .await
        .expect_err("read at a version that is gone");
    assert_eq!(
        refused.code(),
        "oauth.authorization_details_type_modified_concurrently"
    );
    drop(uow);

    let found = read(ports, &tenant, kind.id()).await.expect("found");
    assert_eq!(found.snapshot().version, 1);
    assert_eq!(found.snapshot().settings, first.snapshot().settings);
    assert_eq!(found.snapshot().updated_at, later);
    assert_eq!(found.snapshot().created_at, moment());
    assert_eq!(found.type_name(), "payment_initiation");
    assert_eq!(found.resource_server_id(), server.id());
    // Read again, it changes once more.
    let mut again = found;
    again
        .change(settings("Payment", 15), later, &FakeDigest)
        .expect("valid")
        .expect("changed");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    ports
        .types
        .update(uow.as_mut(), &again)
        .await
        .expect("stored");
    uow.commit().await.expect("commit");
    assert_eq!(
        read(ports, &tenant, kind.id())
            .await
            .expect("found")
            .snapshot()
            .version,
        2
    );
}

async fn a_removed_type_leaves_every_client_of_its_tenant(
    ports: AuthorizationDetailsTypeStorePorts<'_>,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let server = a_server(ports, &tenant, "https://payments.example.com").await;
    let (payment, transfer) = (a_type(&server, "payment"), a_type(&server, "transfer"));
    for kind in [&payment, &transfer] {
        store(ports, &tenant, kind).await.expect("stored");
    }
    let both = a_client(ports, &tenant, &server, &["transfer", "payment"]).await;
    let other = a_client(ports, &tenant, &server, &["transfer"]).await;
    // Another tenant's client that names a type of the same name keeps it.
    let elsewhere = TenantContext::assume(TenantId::generate());
    let their_server = a_server(ports, &elsewhere, "https://payments.example.com").await;
    store(ports, &elsewhere, &a_type(&their_server, "payment"))
        .await
        .expect("stored");
    let theirs = a_client(ports, &elsewhere, &their_server, &["payment"]).await;

    // A type read before a change is not removed.
    let mut changed = payment.clone();
    changed
        .change(settings("Transfer", 20), moment(), &FakeDigest)
        .expect("valid")
        .expect("changed");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    ports
        .types
        .update(uow.as_mut(), &changed)
        .await
        .expect("stored");
    uow.commit().await.expect("commit");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert!(
        !ports
            .types
            .delete(uow.as_mut(), &payment)
            .await
            .expect("delete"),
        "read at a version that is gone"
    );
    drop(uow);
    assert!(read(ports, &tenant, payment.id()).await.is_some());

    let current = read(ports, &tenant, payment.id()).await.expect("found");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert!(
        ports
            .types
            .delete(uow.as_mut(), &current)
            .await
            .expect("delete")
    );
    uow.commit().await.expect("commit");
    assert_eq!(read(ports, &tenant, payment.id()).await, None);
    assert_eq!(names(ports, &tenant, None).await, ["transfer"]);

    let client = |tenant: TenantContext, id| async move {
        let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
        ports
            .clients
            .get(uow.as_mut(), id)
            .await
            .expect("get")
            .expect("the client")
    };
    let now = client(tenant.clone(), both.id()).await;
    assert_eq!(
        now.snapshot().settings.authorization_details_types,
        ["transfer"]
    );
    assert_eq!(
        now.snapshot().version,
        both.snapshot().version + 1,
        "a client changed is a client of a new version"
    );
    let untouched = client(tenant.clone(), other.id()).await;
    assert_eq!(untouched.snapshot(), other.snapshot());
    let kept = client(elsewhere.clone(), theirs.id()).await;
    assert_eq!(kept.snapshot(), theirs.snapshot());
    // Removed already, it is not removed again.
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert!(
        !ports
            .types
            .delete(uow.as_mut(), &current)
            .await
            .expect("delete")
    );
}

async fn types_are_listed_in_the_order_of_their_type(
    ports: AuthorizationDetailsTypeStorePorts<'_>,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let payments = a_server(ports, &tenant, "https://payments.example.com").await;
    let files = a_server(ports, &tenant, "https://files.example.com").await;
    for (server, name) in [
        (&payments, "payment_initiation"),
        (&files, "file_access"),
        (&payments, "Payment"),
        (&payments, "payment"),
        (&files, "https://scheme.example.org/files"),
        (&payments, "account_information"),
    ] {
        store(ports, &tenant, &a_type(server, name))
            .await
            .expect("stored");
    }
    // Byte for byte: capitals before small letters, a prefix first.
    assert_eq!(
        names(ports, &tenant, Some(&payments)).await,
        [
            "Payment",
            "account_information",
            "payment",
            "payment_initiation"
        ]
    );
    assert_eq!(
        names(ports, &tenant, Some(&files)).await,
        ["file_access", "https://scheme.example.org/files"]
    );
    assert_eq!(
        names(ports, &tenant, None).await,
        [
            "Payment",
            "account_information",
            "file_access",
            "https://scheme.example.org/files",
            "payment",
            "payment_initiation"
        ]
    );
}

async fn another_tenant_sees_and_changes_no_type(ports: AuthorizationDetailsTypeStorePorts<'_>) {
    let acme = TenantContext::assume(TenantId::generate());
    let globex = TenantContext::assume(TenantId::generate());
    let server = a_server(ports, &acme, "https://payments.example.com").await;
    let kind = a_type(&server, "payment_initiation");
    store(ports, &acme, &kind).await.expect("stored");
    let client = a_client(ports, &acme, &server, &["payment_initiation"]).await;

    assert_eq!(read(ports, &globex, kind.id()).await, None);
    assert!(names(ports, &globex, None).await.is_empty());
    assert!(names(ports, &globex, Some(&server)).await.is_empty());
    let mut changed = kind.clone();
    changed
        .change(settings("Transfer", 20), moment(), &FakeDigest)
        .expect("valid")
        .expect("changed");
    let mut uow = ports.units_of_work.begin(&globex).await.expect("begin");
    let refused = ports
        .types
        .update(uow.as_mut(), &changed)
        .await
        .expect_err("not Globex's");
    assert_eq!(
        refused.code(),
        "oauth.authorization_details_type_modified_concurrently"
    );
    drop(uow);
    let mut uow = ports.units_of_work.begin(&globex).await.expect("begin");
    assert!(
        !ports
            .types
            .delete(uow.as_mut(), &kind)
            .await
            .expect("delete")
    );
    uow.commit().await.expect("commit");

    // Where it belongs, it is as it was, and so is the client.
    assert_eq!(read(ports, &acme, kind.id()).await, Some(kind));
    let mut uow = ports.units_of_work.begin(&acme).await.expect("begin");
    let still = ports
        .clients
        .get(uow.as_mut(), client.id())
        .await
        .expect("get")
        .expect("the client");
    assert_eq!(still.snapshot(), client.snapshot());
}
