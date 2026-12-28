//! A tenant answered at its own host by the real server binary, against a
//! real database: found from `Host` alone, under an issuer of its own,
//! with `__Host-` cookies, and a token good only at the address it was
//! issued at. See `docs/architecture/contexts/tenant.md`, "A tenant's
//! host", and Decision 0131.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hodor_adapters_crypto::{LocalKeyProvider, OsRandom, SecretKeys, Sha256Digest};
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgApplicationStore, PgClientStore, PgDomainHolders, PgDomainStore, PgHostDirectory,
    PgHostStore, PgKeyStore, PgResourceServerStore, PgTenantDirectory, PgTenantRepository,
};
use hodor_kernel::{Caller, Secret, SystemClock, TenantContext};
use hodor_keys::api::{KeyAlgorithm, KeyService, RotationPolicy};
use hodor_oauth::api::{
    ApplicationPorts, ApplicationService, ApplicationSettings, AuthenticationMethod,
    ClientSettings, ClientType, CreateClient, CreateResourceServer, GrantType,
    ResourceServerSettings, ScopeDefinition,
};
use hodor_tenant::api::{
    CreateTenant, DomainName, DomainPorts, DomainService, HostOffer, HostPorts, HostService,
    TenantService,
};
use hodor_tenant::testing::FakeResolver;
use reqwest::header::{HOST as HOST_HEADER, SET_COOKIE};
use reqwest::{Client, RequestBuilder, StatusCode};
use serde_json::Value;
use std::sync::Arc;

mod support;
use support::{Server, start_server_with};

/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";
/// The name tenants point their hosts at.
const TARGET: &str = "tenants.hodor.example";
/// The port hosts are answered at, as a development stack's: written into
/// the host's issuer.
const PORT: u16 = 8443;
/// Acme's host.
const ACME_HOST: &str = "login.acme.example";
/// The issuer at Acme's host.
const HOST_ISSUER: &str = "https://login.acme.example:8443";
/// The issuer at the installation's address.
const INSTALLATION_ISSUER: &str = "http://localhost:8080/tenants/acme";
const AUDIENCE: &str = "https://api.acme.example";

/// A tenant with a signing key and a service that gets tokens for itself.
struct Tenant {
    context: TenantContext,
    client_id: String,
    secret: String,
}

async fn tenant(database: &TestDatabase, slug: &str) -> Tenant {
    let units = || Arc::new(database.app().clone());
    let clock = Arc::new(SystemClock);
    let created = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.app().clone())),
        clock.clone(),
    )
    .create(
        CreateTenant {
            slug: slug.to_owned(),
            display_name: slug.to_owned(),
            open_registration: false,
            system: false,
        },
        Caller::system(),
    )
    .await
    .expect("tenant");
    let context = TenantContext::assume(created.id());
    let root = Arc::new(SecretKeys::parse(&Secret::from(ROOT_KEY.to_owned())).expect("root"));
    KeyService::new(
        units(),
        Arc::new(PgKeyStore),
        Arc::new(LocalKeyProvider::new(root)),
        clock.clone(),
    )
    .rotate_now(
        &context,
        KeyAlgorithm::Es256,
        &RotationPolicy::DEFAULT,
        Caller::system(),
    )
    .await
    .expect("a signing key");
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: units(),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock,
    });
    let application = applications
        .create_application(
            &context,
            ApplicationSettings {
                name: "Payroll".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    applications
        .create_resource_server(
            &context,
            CreateResourceServer {
                application_id: application.id(),
                audience: AUDIENCE.to_owned(),
                settings: ResourceServerSettings {
                    name: "Payroll interface".to_owned(),
                    scopes: vec![ScopeDefinition {
                        name: "payroll:read".to_owned(),
                        description: "reads payslips".to_owned(),
                    }],
                },
            },
            Caller::system(),
        )
        .await
        .expect("resource server");
    let mut settings = ClientSettings::new(
        "Payroll",
        ClientType::Confidential,
        vec![GrantType::ClientCredentials],
        Vec::new(),
    );
    settings.authentication_method = AuthenticationMethod::ClientSecretBasic;
    settings.allowed_scopes = vec!["payroll:read".to_owned()];
    let (client, secret) = applications
        .create_client(
            &context,
            CreateClient {
                application_id: application.id(),
                client_type: ClientType::Confidential,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    Tenant {
        context,
        client_id: client.id().to_string(),
        secret: secret.expect("a secret").expose().to_owned(),
    }
}

/// The tenants' hosts, as an administrator makes them, with the domain's
/// record published to a resolver of the test's own.
fn hosts(database: &TestDatabase) -> (DomainService, HostService, FakeResolver) {
    let resolver = FakeResolver::default();
    let clock = Arc::new(SystemClock);
    let domains = DomainService::new(DomainPorts {
        units_of_work: Arc::new(database.app().clone()),
        store: Arc::new(PgDomainStore),
        holders: Arc::new(PgDomainHolders::new(database.app().clone())),
        hosts: Arc::new(PgHostStore),
        resolver: Arc::new(resolver.clone()),
        random: Arc::new(OsRandom),
        clock: clock.clone(),
    });
    let hosts = HostService::new(HostPorts {
        units_of_work: Arc::new(database.app().clone()),
        store: Arc::new(PgHostStore),
        domains: Arc::new(PgDomainStore),
        hosts: Arc::new(PgHostDirectory::new(database.app().clone())),
        directory: Arc::new(PgTenantDirectory::new(database.app().clone())),
        clock,
        offer: HostOffer::new(
            Some(DomainName::parse(TARGET).expect("a name")),
            PORT,
            Vec::new(),
        ),
    });
    (domains, hosts, resolver)
}

/// Makes `name`, once verified, the host of `tenant`.
async fn make_host(database: &TestDatabase, tenant: &TenantContext, name: &str) -> HostService {
    let (domains, hosts, resolver) = hosts(database);
    let domain = domains
        .claim(tenant, name, Caller::system())
        .await
        .expect("claimed");
    resolver.publish(&domain);
    let domain = domains
        .verify(tenant, domain.id(), Caller::system())
        .await
        .expect("verified");
    hosts
        .set(tenant, domain.id(), Caller::system())
        .await
        .expect("made the host");
    hosts
}

async fn server(database: &TestDatabase) -> Server {
    let port = PORT.to_string();
    start_server_with(
        database,
        &[
            ("HODOR_SECRET_KEYS", ROOT_KEY),
            ("HODOR_TENANT_HOST_TARGET", TARGET),
            ("HODOR_TENANT_HOST_PORT", &port),
            ("HODOR_MTLS_PUBLIC_URL", "https://mtls.hodor.example"),
        ],
    )
    .await
}

/// A request to the server's public listener, with `Host` set to `host`
/// when one is given, as a browser at that host sends it.
fn at(server: &Server, host: Option<&str>, method: reqwest::Method, path: &str) -> RequestBuilder {
    let request = Client::new().request(method, format!("{}{path}", server.base));
    match host {
        Some(host) => request.header(HOST_HEADER, host),
        None => request,
    }
}

async fn json(request: RequestBuilder) -> (StatusCode, Value) {
    let response = request.send().await.expect("response");
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn token(
    server: &Server,
    host: Option<&str>,
    path: &str,
    tenant: &Tenant,
) -> (StatusCode, Value) {
    json(
        at(
            server,
            host,
            reqwest::Method::POST,
            &format!("{path}/oauth2/token"),
        )
        .header(
            "authorization",
            format!(
                "Basic {}",
                STANDARD.encode(format!("{}:{}", tenant.client_id, tenant.secret))
            ),
        )
        .header("content-type", "application/x-www-form-urlencoded")
        .body("grant_type=client_credentials"),
    )
    .await
}

async fn is_active(
    server: &Server,
    host: Option<&str>,
    path: &str,
    tenant: &Tenant,
    token: &str,
) -> bool {
    let (status, body) = json(
        at(
            server,
            host,
            reqwest::Method::POST,
            &format!("{path}/oauth2/introspect"),
        )
        .header(
            "authorization",
            format!(
                "Basic {}",
                STANDARD.encode(format!("{}:{}", tenant.client_id, tenant.secret))
            ),
        )
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("token={token}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["active"].as_bool().expect("an introspection answer")
}

fn claims_of(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("a JWT");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url");
    serde_json::from_slice(&bytes).expect("claims")
}

#[tokio::test]
async fn a_tenant_is_answered_at_its_host_under_an_issuer_of_its_own() {
    let database = TestDatabase::start().await;
    let acme = tenant(&database, "acme").await;
    make_host(&database, &acme.context, ACME_HOST).await;
    let server = server(&database).await;
    let discovery = "/.well-known/openid-configuration";

    // At the host, every address without the prefix, under the host's issuer.
    let (status, document) = json(at(
        &server,
        Some(ACME_HOST),
        reqwest::Method::GET,
        discovery,
    ))
    .await;
    assert_eq!(status, StatusCode::OK, "{document}");
    assert_eq!(document["issuer"], HOST_ISSUER);
    assert_eq!(
        document["token_endpoint"],
        format!("{HOST_ISSUER}/oauth2/token")
    );
    assert_eq!(document["jwks_uri"], format!("{HOST_ISSUER}/oauth2/jwks"));
    // A host has no address of mutual TLS of its own.
    assert!(
        document.get("mtls_endpoint_aliases").is_none(),
        "{document}"
    );
    // Its name in capitals, with the port and a final dot, is the same host.
    let (status, again) = json(at(
        &server,
        Some("LOGIN.Acme.example.:8443"),
        reqwest::Method::GET,
        discovery,
    ))
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["issuer"], HOST_ISSUER);

    // The installation's address keeps its issuer and its address of
    // mutual TLS.
    let (status, installation) = json(at(
        &server,
        None,
        reqwest::Method::GET,
        &format!("/tenants/acme{discovery}"),
    ))
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(installation["issuer"], INSTALLATION_ISSUER);
    assert!(installation.get("mtls_endpoint_aliases").is_some());

    // A path under /tenants/ is not found at the host, whatever slug it names.
    let (status, problem) = json(at(
        &server,
        Some(ACME_HOST),
        reqwest::Method::GET,
        &format!("/tenants/acme{discovery}"),
    ))
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(problem["code"], "route.not_found");

    // The tenant is found from Host alone: X-Forwarded-Host names nothing.
    let (status, _) = json(
        at(&server, None, reqwest::Method::GET, discovery).header("x-forwarded-host", ACME_HOST),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A name that is no tenant's host is answered as the installation's address.
    let (status, _) = json(at(
        &server,
        Some("elsewhere.example"),
        reqwest::Method::GET,
        discovery,
    ))
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, document) = json(at(
        &server,
        Some("elsewhere.example"),
        reqwest::Method::GET,
        &format!("/tenants/acme{discovery}"),
    ))
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(document["issuer"], INSTALLATION_ISSUER);
}

#[tokio::test]
async fn the_cookies_of_a_host_are_its_own() {
    let database = TestDatabase::start().await;
    let acme = tenant(&database, "acme").await;
    make_host(&database, &acme.context, ACME_HOST).await;
    let server = server(&database).await;

    let cookies = |response: &reqwest::Response| -> Vec<String> {
        response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|value| value.to_str().expect("ascii").to_owned())
            .collect()
    };
    let response = at(
        &server,
        Some(ACME_HOST),
        reqwest::Method::POST,
        "/interaction/sign-in",
    )
    .send()
    .await
    .expect("response");
    assert!(response.status().is_success(), "{}", response.status());
    let set = cookies(&response);
    let sign_in = set
        .iter()
        .find(|cookie| cookie.starts_with("__Host-hodor_signin="))
        .unwrap_or_else(|| panic!("a __Host- cookie: {set:?}"));
    assert!(
        sign_in.contains("Path=/;") || sign_in.ends_with("Path=/"),
        "{sign_in}"
    );
    assert!(!sign_in.contains("Domain="), "{sign_in}");
    assert!(
        set.iter().all(|cookie| !cookie.starts_with("__Secure-")),
        "{set:?}"
    );

    let response = at(
        &server,
        None,
        reqwest::Method::POST,
        "/tenants/acme/interaction/sign-in",
    )
    .send()
    .await
    .expect("response");
    let set = cookies(&response);
    assert!(
        set.iter()
            .any(|cookie| cookie.starts_with("__Secure-hodor_signin=")
                && cookie.contains("Path=/tenants/acme")),
        "{set:?}"
    );
}

#[tokio::test]
async fn a_token_is_good_only_at_the_address_it_was_issued_at() {
    let database = TestDatabase::start().await;
    let acme = tenant(&database, "acme").await;
    let globex = tenant(&database, "globex").await;
    let hosts = make_host(&database, &acme.context, ACME_HOST).await;
    let server = server(&database).await;

    let (status, answer) = token(&server, Some(ACME_HOST), "", &acme).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let at_host = answer["access_token"].as_str().expect("token").to_owned();
    assert_eq!(claims_of(&at_host)["iss"], HOST_ISSUER);
    let (status, answer) = token(&server, None, "/tenants/acme", &acme).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let at_installation = answer["access_token"].as_str().expect("token").to_owned();
    assert_eq!(claims_of(&at_installation)["iss"], INSTALLATION_ISSUER);

    // Each is active at its own address, and unknown at the other.
    assert!(is_active(&server, Some(ACME_HOST), "", &acme, &at_host).await);
    assert!(!is_active(&server, None, "/tenants/acme", &acme, &at_host).await);
    assert!(is_active(&server, None, "/tenants/acme", &acme, &at_installation).await);
    assert!(!is_active(&server, Some(ACME_HOST), "", &acme, &at_installation).await);
    let userinfo = |host: Option<&'static str>, path: &'static str, token: String| {
        let request = at(
            &server,
            host,
            reqwest::Method::GET,
            &format!("{path}/oauth2/userinfo"),
        )
        .bearer_auth(token);
        async move { request.send().await.expect("response").status() }
    };
    assert_eq!(
        userinfo(None, "/tenants/acme", at_host.clone()).await,
        StatusCode::UNAUTHORIZED
    );

    // Globex's service is unknown at Acme's host.
    let (status, _) = token(&server, Some(ACME_HOST), "", &globex).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The web server is told which names are hosts.
    let asked = |name: &str| {
        Client::new()
            .get(format!("{}/tenant-hosts?domain={name}", server.ops))
            .send()
    };
    assert_eq!(
        asked(ACME_HOST).await.expect("response").status(),
        StatusCode::OK
    );
    assert_eq!(
        asked("elsewhere.example").await.expect("response").status(),
        StatusCode::NOT_FOUND
    );

    // A host removed is no longer answered, nor given a certificate.
    hosts
        .remove(&acme.context, Caller::system())
        .await
        .expect("removed");
    let (status, _) = json(at(
        &server,
        Some(ACME_HOST),
        reqwest::Method::GET,
        "/.well-known/openid-configuration",
    ))
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        asked(ACME_HOST).await.expect("response").status(),
        StatusCode::NOT_FOUND
    );
}
