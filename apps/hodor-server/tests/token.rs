//! An application exchanges its code for an access token at the real
//! server binary, against a real database, and checks the token with a
//! library of its own against the published key set.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hodor_adapters_crypto::{
    Argon2Parameters, Argon2idHasher, HashingLimits, LocalKeyProvider, OsRandom, SecretKeys,
    Sha256Digest,
};
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgApplicationStore, PgClientStore, PgInvitationRepository, PgKeyStore,
    PgOrganizationRepository, PgPasswordStore, PgResourceServerStore, PgTenantDirectory,
    PgTenantRepository, PgUserRepository,
};
use hodor_credential::api::{CredentialService, NewPassword, PasswordRules};
use hodor_identity::api::{
    CreateUser, IdentifierKind, IdentityService, OrganizationService, Profile, UserKind,
};
use hodor_kernel::{Caller, Secret, SystemClock, TenantContext};
use hodor_keys::api::{KeyAlgorithm, KeyService, RotationPolicy};
use hodor_oauth::api::{
    ASSERTION_TYPE, ApplicationId, ApplicationPorts, ApplicationService, ApplicationSettings,
    AuthenticationMethod, ClientId, ClientSettings, ClientType, CreateClient, CreateResourceServer,
    EncryptionChoice, GrantType, IdTokenAlgorithm, ResourceServerSettings, ScopeDefinition,
    s256_challenge,
};
use hodor_tenant::api::{CreateTenant, TenantService};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

mod support;
use support::{Browser, MEMORY_KIBIBYTES, PASSES, Server, start_server_with};

const PASSWORD: &str = "correct horse battery staple";
const REDIRECT: &str = "https://payroll.example.com/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const AUDIENCE: &str = "https://api.payroll.example.com";
/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";

fn issuer(slug: &str) -> String {
    format!("http://localhost:8080/tenants/{slug}")
}

struct Tenant {
    applications: ApplicationService,
    context: TenantContext,
    application: ApplicationId,
}

/// A tenant with Ana, who has a password, an active signing key, and a
/// first-party application with a resource server.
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
    let ana = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
        .create(
            &context,
            CreateUser {
                kind: UserKind::Human,
                identifiers: vec![(IdentifierKind::Email, "ana@example.com".to_owned())],
                profile: Profile::default(),
                confirmed: true,
            },
            Caller::system(),
        )
        .await
        .expect("user")
        .id();
    let hasher = Argon2idHasher::new(
        Argon2Parameters {
            memory_kibibytes: MEMORY_KIBIBYTES,
            passes: PASSES,
            lanes: 1,
        },
        HashingLimits {
            concurrent: 2,
            queued: 8,
        },
        Arc::new(OsRandom),
    )
    .expect("hasher");
    CredentialService::new(
        units(),
        Arc::new(PgPasswordStore),
        Arc::new(hasher),
        clock.clone(),
    )
    .set_password(
        &context,
        ana,
        NewPassword {
            password: &Secret::from(PASSWORD.to_owned()),
            rules: PasswordRules {
                min_length: 12,
                max_length: 128,
                history_depth: 5,
                reject_breached: false,
                refuse_when_unreachable: false,
            },
            own_names: &[],
        },
        false,
        Caller::system(),
    )
    .await
    .expect("password");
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
    Tenant {
        applications,
        context,
        application: application.id(),
    }
}

/// A client of the tenant's application, with its secret if it has one.
async fn client(
    tenant: &Tenant,
    client_type: ClientType,
    method: AuthenticationMethod,
) -> (ClientId, Option<String>) {
    client_with(
        tenant,
        client_type,
        method,
        vec![GrantType::AuthorizationCode],
    )
    .await
}

/// A client allowed `grants`, with its secret if it has one.
async fn client_with(
    tenant: &Tenant,
    client_type: ClientType,
    method: AuthenticationMethod,
    grants: Vec<GrantType>,
) -> (ClientId, Option<String>) {
    client_configured(tenant, client_type, method, grants, |_| {}).await
}

/// The client of [`client_with`], its settings changed by `configure`.
async fn client_configured(
    tenant: &Tenant,
    client_type: ClientType,
    method: AuthenticationMethod,
    grants: Vec<GrantType>,
    configure: impl FnOnce(&mut ClientSettings),
) -> (ClientId, Option<String>) {
    let redirects = if grants.contains(&GrantType::AuthorizationCode) {
        vec![REDIRECT.to_owned()]
    } else {
        Vec::new()
    };
    let mut settings = ClientSettings::new("Payroll", client_type, grants, redirects);
    settings.authentication_method = method;
    settings.allowed_scopes = vec!["openid".to_owned(), "payroll:read".to_owned()];
    configure(&mut settings);
    let (client, secret) = tenant
        .applications
        .create_client(
            &tenant.context,
            CreateClient {
                application_id: tenant.application,
                client_type,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    (client.id(), secret.map(|value| value.expose().to_owned()))
}

async fn server(database: &TestDatabase) -> Server {
    start_server_with(database, &[("HODOR_SECRET_KEYS", ROOT_KEY)]).await
}

fn authorize_query(client_id: ClientId, extra: &[(&str, &str)]) -> String {
    let challenge = s256_challenge(VERIFIER, &Sha256Digest);
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", &client_id.to_string()),
            ("redirect_uri", REDIRECT),
            ("scope", "openid payroll:read"),
            ("resource", AUDIENCE),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ])
        .extend_pairs(extra.iter().copied())
        .finish()
}

/// A code for `client_id`, from a browser that is signed in already.
async fn code(browser: &mut Browser, slug: &str, client_id: ClientId) -> String {
    code_with(browser, slug, client_id, &[]).await
}

/// A code for `client_id` with more parameters of the request, from a
/// browser that is signed in already.
async fn code_with(
    browser: &mut Browser,
    slug: &str,
    client_id: ClientId,
    extra: &[(&str, &str)],
) -> String {
    let (status, location, body) = browser
        .navigate(
            Method::GET,
            &format!(
                "/tenants/{slug}/oauth2/authorize?{}",
                authorize_query(client_id, extra)
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let location = location.expect("a redirect");
    let (_, query) = location.split_once('?').expect("a query");
    let answer: BTreeMap<String, String> = form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    answer["code"].clone()
}

struct Answer {
    status: StatusCode,
    headers: reqwest::header::HeaderMap,
    body: Value,
}

async fn token(
    server: &Server,
    slug: &str,
    basic: Option<(&str, &str)>,
    pairs: &[(&str, &str)],
) -> Answer {
    let mut request = reqwest::Client::new()
        .post(format!("{}/tenants/{slug}/oauth2/token", server.base))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs(pairs)
                .finish(),
        );
    if let Some((id, secret)) = basic {
        request = if secret.starts_with("spiffe://") {
            request.body(support::spiffe::form(slug, id, secret, pairs))
        } else {
            request.basic_auth(id, Some(secret))
        };
    }
    let response = request.send().await.expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.json().await.unwrap_or(Value::Null);
    Answer {
        status,
        headers,
        body,
    }
}

fn redeem<'a>(code: &'a str, extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut pairs = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
    ];
    pairs.extend_from_slice(extra);
    pairs
}

#[tokio::test]
async fn an_application_gets_an_access_token_anyone_can_check() {
    let database = TestDatabase::start().await;
    let acme = tenant(&database, "acme").await;
    let globex = tenant(&database, "globex").await;
    let (client_id, _) = client(&acme, ClientType::Public, AuthenticationMethod::None).await;
    let (globex_client, _) = client(&globex, ClientType::Public, AuthenticationMethod::None).await;
    let server = server(&database).await;
    let mut browser = Browser::not_following(&server);
    let (_, signed_in) = browser.sign_in("acme", "ana@example.com", PASSWORD).await;
    assert_eq!(signed_in["status"], "completed");

    let code = code(&mut browser, "acme", client_id).await;
    let id = client_id.to_string();
    let answer = token(&server, "acme", None, &redeem(&code, &[("client_id", &id)])).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.headers["cache-control"], "no-store");
    assert_eq!(answer.headers["pragma"], "no-cache");
    assert_eq!(answer.body["token_type"], "Bearer");
    assert_eq!(answer.body["expires_in"], 300);
    assert_eq!(answer.body["scope"], "openid payroll:read");
    assert!(answer.body.get("refresh_token").is_none());
    let access_token = answer.body["access_token"]
        .as_str()
        .expect("token")
        .to_owned();

    // Checked with a library of its own against the published key set.
    let key_set: JwkSet = reqwest::get(format!("{}/tenants/acme/oauth2/jwks", server.base))
        .await
        .expect("key set")
        .json()
        .await
        .expect("JSON");
    let header = decode_header(&access_token).expect("header");
    assert_eq!(header.alg, Algorithm::ES256);
    assert_eq!(header.typ.as_deref(), Some("at+jwt"));
    let kid = header.kid.expect("kid");
    let jwk = key_set.find(&kid).expect("the signing key is published");
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_audience(&[AUDIENCE]);
    validation.set_issuer(&[issuer("acme")]);
    validation.set_required_spec_claims(&["exp", "iat", "iss", "sub", "aud"]);
    let claims = decode::<Value>(
        &access_token,
        &DecodingKey::from_jwk(jwk).expect("key"),
        &validation,
    )
    .expect("the token checks")
    .claims;
    assert_eq!(claims["client_id"], id);
    assert_eq!(claims["scope"], "openid payroll:read");
    assert!(claims["jti"].as_str().is_some_and(|jti| jti.len() == 22));
    assert!(claims["auth_time"].as_i64().is_some());

    // The token is checked against Globex's key set: refused.
    let globex_keys: JwkSet = reqwest::get(format!("{}/tenants/globex/oauth2/jwks", server.base))
        .await
        .expect("key set")
        .json()
        .await
        .expect("JSON");
    assert!(
        globex_keys.find(&kid).is_none(),
        "one tenant's key, not another's"
    );

    // A code redeems once.
    let again = token(&server, "acme", None, &redeem(&code, &[("client_id", &id)])).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert_eq!(again.body["error"], "invalid_grant");

    // Acme's code and client mean nothing at Globex.
    let fresh = self::code(&mut browser, "acme", client_id).await;
    let at_globex = token(
        &server,
        "globex",
        None,
        &redeem(&fresh, &[("client_id", &id)]),
    )
    .await;
    assert_eq!(at_globex.status, StatusCode::UNAUTHORIZED);
    assert_eq!(at_globex.body["error"], "invalid_client");
    let globex_id = globex_client.to_string();
    let foreign = token(
        &server,
        "globex",
        None,
        &redeem(&fresh, &[("client_id", &globex_id)]),
    )
    .await;
    assert_eq!(foreign.body["error"], "invalid_grant");

    // A wrong verifier is refused, and the code stays unredeemed for no one
    // else.
    let wrong = token(
        &server,
        "acme",
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", &fresh),
            ("redirect_uri", REDIRECT),
            (
                "code_verifier",
                "a-wrong-verifier-that-is-long-enough-to-be-one",
            ),
            ("client_id", &id),
        ],
    )
    .await;
    assert_eq!(wrong.body["error"], "invalid_grant");

    // Neither the token nor the code is stored anywhere.
    let everything: String = sqlx::query_scalar(
        r#"SELECT concat(
               (SELECT string_agg(to_jsonb(t)::text, '') FROM oauth.authorization_code t),
               (SELECT string_agg(to_jsonb(t)::text, '') FROM platform.outbox t))"#,
    )
    .fetch_one(database.owner())
    .await
    .expect("dump");
    assert!(!everything.contains(&access_token));
    assert!(!everything.contains(&code));
    assert!(everything.contains("oauth.access_token_issued"));
}

fn seconds_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

#[tokio::test]
async fn a_confidential_client_proves_who_it_is_its_own_way() {
    let database = TestDatabase::start().await;
    let acme = tenant(&database, "acme").await;
    let (secret_client, secret) = client(
        &acme,
        ClientType::Confidential,
        AuthenticationMethod::ClientSecretBasic,
    )
    .await;
    let secret = secret.expect("a secret");
    let (signing_client, _) = client(
        &acme,
        ClientType::Confidential,
        AuthenticationMethod::PrivateKeyJwt,
    )
    .await;
    // The client's own key pair; Hodor is given only its public half.
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .expect("key");
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).expect("pair");
    let point = pair.public_key().as_ref();
    let jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": "payroll-2026",
        "alg": "ES256",
        "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
    });
    acme.applications
        .add_client_key(
            &acme.context,
            signing_client,
            &jwk.to_string(),
            Caller::system(),
        )
        .await
        .expect("key");
    let server = server(&database).await;
    let mut browser = Browser::not_following(&server);
    browser.sign_in("acme", "ana@example.com", PASSWORD).await;

    // A wrong secret: 401, with the challenge of Basic.
    let id = secret_client.to_string();
    let code = code(&mut browser, "acme", secret_client).await;
    let wrong = token(
        &server,
        "acme",
        Some((
            &id,
            "hodor_cs_0000000000000000000000000000000000000000000000000000000000000000",
        )),
        &redeem(&code, &[]),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.body["error"], "invalid_client");
    assert_eq!(
        wrong.headers["www-authenticate"],
        format!("Basic realm=\"{}\"", issuer("acme")).as_str()
    );
    // The secret in the form is not how this client was registered.
    let in_form = token(
        &server,
        "acme",
        None,
        &redeem(&code, &[("client_id", &id), ("client_secret", &secret)]),
    )
    .await;
    assert_eq!(in_form.status, StatusCode::UNAUTHORIZED);
    assert!(in_form.headers.get("www-authenticate").is_none());
    let right = token(&server, "acme", Some((&id, &secret)), &redeem(&code, &[])).await;
    assert_eq!(right.status, StatusCode::OK, "{}", right.body);

    // An assertion signed with the client's key, used once.
    let signing_id = signing_client.to_string();
    let encoding = EncodingKey::from_ec_der(pkcs8.as_ref());
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some("payroll-2026".to_owned());
    let assertion = jsonwebtoken::encode(
        &header,
        &json!({
            "iss": signing_id,
            "sub": signing_id,
            "aud": format!("{}/oauth2/token", issuer("acme")),
            "exp": seconds_now() + 60,
            "iat": seconds_now(),
            "jti": "payroll-assertion-1",
        }),
        &encoding,
    )
    .expect("assertion");
    let with_assertion = [
        ("client_assertion_type", ASSERTION_TYPE),
        ("client_assertion", assertion.as_str()),
    ];
    let code = self::code(&mut browser, "acme", signing_client).await;
    let first = token(&server, "acme", None, &redeem(&code, &with_assertion)).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let code = self::code(&mut browser, "acme", signing_client).await;
    let reused = token(&server, "acme", None, &redeem(&code, &with_assertion)).await;
    assert_eq!(reused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reused.body["error"], "invalid_client");

    // Proving it two ways at once is malformed.
    let both = token(
        &server,
        "acme",
        Some((&id, &secret)),
        &redeem(&code, &with_assertion),
    )
    .await;
    assert_eq!(both.status, StatusCode::BAD_REQUEST);
    assert_eq!(both.body["error"], "invalid_request");

    // Only a form, and only POST.
    let not_a_form = reqwest::Client::new()
        .post(format!("{}/tenants/acme/oauth2/token", server.base))
        .json(&json!({"grant_type": "authorization_code"}))
        .send()
        .await
        .expect("response");
    assert_eq!(not_a_form.status(), StatusCode::BAD_REQUEST);
    let get = reqwest::get(format!("{}/tenants/acme/oauth2/token", server.base))
        .await
        .expect("response");
    assert_eq!(get.status(), StatusCode::METHOD_NOT_ALLOWED);
}

/// Checks `token` against the tenant's published key set, for `AUDIENCE`.
async fn checked(server: &Server, slug: &str, token: &str) -> Value {
    let key_set: JwkSet = reqwest::get(format!("{}/tenants/{slug}/oauth2/jwks", server.base))
        .await
        .expect("key set")
        .json()
        .await
        .expect("JSON");
    let kid = decode_header(token).expect("header").kid.expect("kid");
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_audience(&[AUDIENCE]);
    validation.set_issuer(&[issuer(slug)]);
    decode::<Value>(
        token,
        &DecodingKey::from_jwk(key_set.find(&kid).expect("published")).expect("key"),
        &validation,
    )
    .expect("the token checks")
    .claims
}

#[tokio::test]
async fn a_refresh_token_moves_at_every_use_and_its_reuse_ends_it() {
    let database = TestDatabase::start().await;
    let acme = tenant(&database, "acme").await;
    let (client_id, _) = client_with(
        &acme,
        ClientType::Public,
        AuthenticationMethod::None,
        vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
    )
    .await;
    let server = start_server_with(
        &database,
        &[
            ("HODOR_SECRET_KEYS", ROOT_KEY),
            ("HODOR_REFRESH_RETRY_SECONDS", "1"),
        ],
    )
    .await;
    let mut browser = Browser::not_following(&server);
    browser.sign_in("acme", "ana@example.com", PASSWORD).await;
    let id = client_id.to_string();
    let code = code(&mut browser, "acme", client_id).await;
    let first = token(&server, "acme", None, &redeem(&code, &[("client_id", &id)])).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let one = first.body["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_owned();
    let refresh = |token: String| {
        let id = id.clone();
        let server = &server;
        async move {
            self::token(
                server,
                "acme",
                None,
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", &token),
                    ("client_id", &id),
                ],
            )
            .await
        }
    };

    // Two refreshes with the same token at the same moment: one moves the
    // family, the other is answered as a retry, with the same next token.
    let (left, right) = tokio::join!(refresh(one.clone()), refresh(one.clone()));
    assert_eq!(left.status, StatusCode::OK, "{}", left.body);
    assert_eq!(right.status, StatusCode::OK, "{}", right.body);
    assert_eq!(left.headers["cache-control"], "no-store");
    let two = left.body["refresh_token"]
        .as_str()
        .expect("next")
        .to_owned();
    assert_eq!(right.body["refresh_token"], two.as_str());
    assert_ne!(two, one);
    let access = left.body["access_token"].as_str().expect("access token");
    let claims = checked(&server, "acme", access).await;
    assert_eq!(claims["scope"], "openid payroll:read");
    assert_eq!(claims["client_id"], id);

    // Past the window, the first token again is reuse: the family ends.
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let reused = refresh(one.clone()).await;
    assert_eq!(reused.status, StatusCode::BAD_REQUEST);
    assert_eq!(reused.body["error"], "invalid_grant");
    let newest = refresh(two.clone()).await;
    assert_eq!(newest.body["error"], "invalid_grant", "the family is over");

    let (status, reason): (String, Option<String>) =
        sqlx::query_as("SELECT status, revocation_reason FROM oauth.refresh_token_family")
            .fetch_one(database.owner())
            .await
            .expect("the family");
    assert_eq!(status, "revoked");
    assert_eq!(reason.as_deref(), Some("refresh_token_reused"));
    let everything: String = sqlx::query_scalar(
        r#"SELECT concat(
               (SELECT string_agg(to_jsonb(t)::text, '') FROM oauth.refresh_token_family t),
               (SELECT string_agg(to_jsonb(t)::text, '') FROM oauth.refresh_token t),
               (SELECT string_agg(to_jsonb(t)::text, '') FROM platform.outbox t))"#,
    )
    .fetch_one(database.owner())
    .await
    .expect("dump");
    for token in [&one, &two] {
        assert!(!everything.contains(token.as_str()), "no token is stored");
    }
    assert!(everything.contains("oauth.refresh_token_family_revoked"));
}

#[tokio::test]
async fn a_refresh_token_without_offline_access_ends_with_the_session() {
    let database = TestDatabase::start().await;
    let acme = tenant(&database, "acme").await;
    let (client_id, _) = client_with(
        &acme,
        ClientType::Public,
        AuthenticationMethod::None,
        vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
    )
    .await;
    let server = server(&database).await;
    let mut browser = Browser::not_following(&server);
    browser.sign_in("acme", "ana@example.com", PASSWORD).await;
    let id = client_id.to_string();
    let code = code(&mut browser, "acme", client_id).await;
    let first = token(&server, "acme", None, &redeem(&code, &[("client_id", &id)])).await;
    let one = first.body["refresh_token"].as_str().expect("refresh token");

    // The session ends, as signing out ends it.
    let ended = sqlx::query(
        "UPDATE session.session SET revoked_at = now(), revocation_reason = 'signed_out'",
    )
    .execute(database.owner())
    .await
    .expect("ended");
    assert_eq!(ended.rows_affected(), 1);
    let after = token(
        &server,
        "acme",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", one),
            ("client_id", &id),
        ],
    )
    .await;
    assert_eq!(after.status, StatusCode::BAD_REQUEST);
    assert_eq!(after.body["error"], "invalid_grant");
}

#[tokio::test]
async fn a_service_gets_a_token_for_itself_with_its_credentials() {
    let database = TestDatabase::start().await;
    let acme = tenant(&database, "acme").await;
    let globex = tenant(&database, "globex").await;
    let (service, secret) = client_with(
        &acme,
        ClientType::Confidential,
        AuthenticationMethod::ClientSecretBasic,
        vec![GrantType::ClientCredentials],
    )
    .await;
    let secret = secret.expect("a secret");
    let (public, _) = client(&acme, ClientType::Public, AuthenticationMethod::None).await;
    let (globex_service, _) = client_with(
        &globex,
        ClientType::Confidential,
        AuthenticationMethod::ClientSecretBasic,
        vec![GrantType::ClientCredentials],
    )
    .await;
    let server = server(&database).await;
    let id = service.to_string();

    let answer = token(
        &server,
        "acme",
        Some((&id, &secret)),
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert!(answer.body.get("refresh_token").is_none());
    assert_eq!(answer.body["scope"], "payroll:read");
    let claims = checked(
        &server,
        "acme",
        answer.body["access_token"].as_str().expect("token"),
    )
    .await;
    assert_eq!(claims["sub"], id);
    assert_eq!(claims["client_id"], id);
    assert!(claims.get("auth_time").is_none());

    let openid = token(
        &server,
        "acme",
        Some((&id, &secret)),
        &[("grant_type", "client_credentials"), ("scope", "openid")],
    )
    .await;
    assert_eq!(openid.body["error"], "invalid_scope");
    let public_id = public.to_string();
    let refused = token(
        &server,
        "acme",
        None,
        &[
            ("grant_type", "client_credentials"),
            ("client_id", &public_id),
        ],
    )
    .await;
    assert_eq!(refused.body["error"], "unauthorized_client");
    // Acme's service is unknown at Globex, and Globex's at Acme.
    let elsewhere = token(
        &server,
        "globex",
        Some((&id, &secret)),
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_eq!(elsewhere.status, StatusCode::UNAUTHORIZED);
    let globex_id = globex_service.to_string();
    let foreign = token(
        &server,
        "acme",
        Some((&globex_id, &secret)),
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_eq!(foreign.status, StatusCode::UNAUTHORIZED);
}

/// A request to the revocation or introspection endpoint, with the client's
/// secret in `Basic` or its identifier in the form.
async fn ask_about(
    server: &Server,
    slug: &str,
    endpoint: &str,
    client: (&str, Option<&str>),
    token: &str,
) -> Answer {
    let (id, secret) = client;
    let mut pairs = vec![("token", token)];
    if secret.is_none() {
        pairs.push(("client_id", id));
    }
    let mut request = reqwest::Client::new()
        .post(format!("{}/tenants/{slug}/oauth2/{endpoint}", server.base))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs(pairs)
                .finish(),
        );
    if let Some(secret) = secret {
        request = if secret.starts_with("spiffe://") {
            request.body(support::spiffe::form(slug, id, secret, &[("token", token)]))
        } else {
            request.basic_auth(id, Some(secret))
        };
    }
    let response = request.send().await.expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let text = response.text().await.expect("body");
    Answer {
        status,
        headers,
        body: serde_json::from_str(&text).unwrap_or(Value::Null),
    }
}

async fn is_active(server: &Server, slug: &str, client: (&str, Option<&str>), token: &str) -> bool {
    let answer = ask_about(server, slug, "introspect", client, token).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.headers["cache-control"], "no-store");
    match answer.body["active"].as_bool() {
        Some(true) => true,
        Some(false) => {
            assert_eq!(answer.body, json!({"active": false}), "nothing more");
            false
        }
        None => panic!("not an introspection answer: {}", answer.body),
    }
}

async fn userinfo_status(server: &Server, slug: &str, token: &str) -> StatusCode {
    reqwest::Client::new()
        .get(format!("{}/tenants/{slug}/oauth2/userinfo", server.base))
        .bearer_auth(token)
        .send()
        .await
        .expect("response")
        .status()
}

#[tokio::test]
async fn a_client_revokes_and_introspects_its_own_tokens_and_no_one_else_s() {
    let database = TestDatabase::start().await;
    let acme = tenant(&database, "acme").await;
    let globex = tenant(&database, "globex").await;
    let grants = vec![GrantType::AuthorizationCode, GrantType::RefreshToken];
    let (owner_id, owner_secret) = client_with(
        &acme,
        ClientType::Confidential,
        AuthenticationMethod::ClientSecretBasic,
        grants.clone(),
    )
    .await;
    let (public_id, _) = client_with(
        &acme,
        ClientType::Public,
        AuthenticationMethod::None,
        grants.clone(),
    )
    .await;
    // A client of another application, which owns no resource server.
    let elsewhere = acme
        .applications
        .create_application(
            &acme.context,
            ApplicationSettings {
                name: "Billing".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    let mut settings = ClientSettings::new(
        "Billing",
        ClientType::Confidential,
        vec![GrantType::ClientCredentials],
        Vec::new(),
    );
    settings.authentication_method = AuthenticationMethod::ClientSecretBasic;
    let (stranger, stranger_secret) = acme
        .applications
        .create_client(
            &acme.context,
            CreateClient {
                application_id: elsewhere.id(),
                client_type: ClientType::Confidential,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    let (globex_id, globex_secret) = client_with(
        &globex,
        ClientType::Confidential,
        AuthenticationMethod::ClientSecretBasic,
        grants,
    )
    .await;
    let server = server(&database).await;
    let mut browser = Browser::not_following(&server);
    browser.sign_in("acme", "ana@example.com", PASSWORD).await;

    let owner = owner_id.to_string();
    let owner_secret = owner_secret.expect("a secret");
    let as_owner = (owner.as_str(), Some(owner_secret.as_str()));
    let code = code(&mut browser, "acme", owner_id).await;
    let issued = token(
        &server,
        "acme",
        Some((&owner, &owner_secret)),
        &redeem(&code, &[]),
    )
    .await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let access = issued.body["access_token"]
        .as_str()
        .expect("access")
        .to_owned();
    let refresh = issued.body["refresh_token"]
        .as_str()
        .expect("refresh")
        .to_owned();

    // Introspection says what the token says.
    let answer = ask_about(&server, "acme", "introspect", as_owner, &access).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["active"], true);
    assert_eq!(answer.body["client_id"], owner);
    assert_eq!(answer.body["token_type"], "Bearer");
    assert_eq!(answer.body["iss"], issuer("acme"));
    assert!(is_active(&server, "acme", as_owner, &refresh).await);
    assert_eq!(
        userinfo_status(&server, "acme", &access).await,
        StatusCode::OK
    );

    // Another client learns nothing and ends nothing.
    let stranger = stranger.id().to_string();
    let stranger_secret = stranger_secret.expect("a secret").expose().to_owned();
    let as_stranger = (stranger.as_str(), Some(stranger_secret.as_str()));
    for token in [&access, &refresh] {
        assert!(!is_active(&server, "acme", as_stranger, token).await);
        let revoked = ask_about(&server, "acme", "revoke", as_stranger, token).await;
        assert_eq!(revoked.status, StatusCode::OK);
        assert!(is_active(&server, "acme", as_owner, token).await);
    }
    // Nor does a client of another tenant, at its own tenant.
    let globex = globex_id.to_string();
    let globex_secret = globex_secret.expect("a secret");
    let as_globex = (globex.as_str(), Some(globex_secret.as_str()));
    for token in [&access, &refresh] {
        assert!(!is_active(&server, "globex", as_globex, token).await);
        ask_about(&server, "globex", "revoke", as_globex, token).await;
        assert!(is_active(&server, "acme", as_owner, token).await);
    }
    // A public client may not introspect.
    let public = public_id.to_string();
    let refused = ask_about(&server, "acme", "introspect", (&public, None), &access).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused.body["error"], "invalid_client");

    // The owner revokes the access token: introspection and UserInfo refuse
    // it, and the refresh token stays.
    let revoked = ask_about(&server, "acme", "revoke", as_owner, &access).await;
    assert_eq!(revoked.status, StatusCode::OK);
    assert_eq!(revoked.headers["cache-control"], "no-store");
    assert_eq!(revoked.body, Value::Null, "an empty body");
    assert!(!is_active(&server, "acme", as_owner, &access).await);
    assert_eq!(
        userinfo_status(&server, "acme", &access).await,
        StatusCode::UNAUTHORIZED
    );
    let refreshed = token(
        &server,
        "acme",
        Some((&owner, &owner_secret)),
        &[("grant_type", "refresh_token"), ("refresh_token", &refresh)],
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
    let newer_access = refreshed.body["access_token"]
        .as_str()
        .expect("access")
        .to_owned();
    let newer_refresh = refreshed.body["refresh_token"]
        .as_str()
        .expect("refresh")
        .to_owned();
    assert!(is_active(&server, "acme", as_owner, &newer_access).await);

    // The owner revokes the refresh token: its family, its grant and every
    // access token of the grant end.
    ask_about(&server, "acme", "revoke", as_owner, &newer_refresh).await;
    assert!(!is_active(&server, "acme", as_owner, &newer_access).await);
    assert!(!is_active(&server, "acme", as_owner, &newer_refresh).await);
    let again = token(
        &server,
        "acme",
        Some((&owner, &owner_secret)),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &newer_refresh),
        ],
    )
    .await;
    assert_eq!(again.body["error"], "invalid_grant");

    // What was kept: records by `jti`, never a token.
    let (revoked_records,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM oauth.access_token WHERE revocation_reason = 'revoked_by_client'",
    )
    .fetch_one(database.owner())
    .await
    .expect("count");
    assert_eq!(revoked_records, 1, "the one access token revoked by itself");
    let everything: String = sqlx::query_scalar(
        r#"SELECT concat(
               (SELECT string_agg(to_jsonb(t)::text, '') FROM oauth.access_token t),
               (SELECT string_agg(to_jsonb(t)::text, '') FROM platform.outbox t))"#,
    )
    .fetch_one(database.owner())
    .await
    .expect("dump");
    for token in [&access, &refresh, &newer_access, &newer_refresh] {
        assert!(!everything.contains(token.as_str()), "no token is stored");
    }
    assert!(everything.contains("oauth.access_token_revoked"));
}

/// A token for the SCIM server of the tenant, from a directory's client
/// of its own: the resource server `urn:hodor:scim` and its scope.
async fn scim_token(server: &Server, tenant: &Tenant, slug: &str) -> String {
    let scim = tenant
        .applications
        .create_application(
            &tenant.context,
            ApplicationSettings {
                name: "SCIM".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    tenant
        .applications
        .create_resource_server(
            &tenant.context,
            CreateResourceServer {
                application_id: scim.id(),
                audience: "urn:hodor:scim".to_owned(),
                settings: ResourceServerSettings {
                    name: "SCIM".to_owned(),
                    scopes: vec![ScopeDefinition {
                        name: "scim".to_owned(),
                        description: "provisions people".to_owned(),
                    }],
                },
            },
            Caller::system(),
        )
        .await
        .expect("resource server");
    let mut settings = ClientSettings::new(
        "Directory",
        ClientType::Confidential,
        vec![GrantType::ClientCredentials],
        Vec::new(),
    );
    settings.authentication_method = AuthenticationMethod::ClientSecretBasic;
    settings.allowed_scopes = vec!["scim".to_owned()];
    let (client, secret) = tenant
        .applications
        .create_client(
            &tenant.context,
            CreateClient {
                application_id: scim.id(),
                client_type: ClientType::Confidential,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    let id = client.id().to_string();
    let secret = secret.expect("a secret").expose().to_owned();
    let answer = token(
        server,
        slug,
        Some((&id, &secret)),
        &[
            ("grant_type", "client_credentials"),
            ("resource", "urn:hodor:scim"),
            ("scope", "scim"),
        ],
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.body["access_token"]
        .as_str()
        .expect("a token")
        .to_owned()
}

#[tokio::test]
async fn a_person_deprovisioned_through_scim_loses_sessions_and_tokens_at_once() {
    let database = TestDatabase::start().await;
    let acme = tenant(&database, "acme").await;
    let (client_id, _) = client_with(
        &acme,
        ClientType::Public,
        AuthenticationMethod::None,
        vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
    )
    .await;
    let server = server(&database).await;
    let mut browser = Browser::not_following(&server);
    browser.sign_in("acme", "ana@example.com", PASSWORD).await;
    let id = client_id.to_string();
    let code = code(&mut browser, "acme", client_id).await;
    let issued = token(&server, "acme", None, &redeem(&code, &[("client_id", &id)])).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let access = issued.body["access_token"]
        .as_str()
        .expect("access")
        .to_owned();
    let refresh = issued.body["refresh_token"]
        .as_str()
        .expect("refresh")
        .to_owned();
    assert_eq!(
        userinfo_status(&server, "acme", &access).await,
        StatusCode::OK
    );

    // The directory finds Ana and sets her inactive.
    let directory = scim_token(&server, &acme, "acme").await;
    let found: Value = reqwest::Client::new()
        .get(format!(
            "{}/tenants/acme/scim/v2/Users?filter=userName%20eq%20%22ana%40example.com%22",
            server.base
        ))
        .bearer_auth(&directory)
        .send()
        .await
        .expect("response")
        .json()
        .await
        .expect("a list");
    let ana = found["Resources"][0]["id"]
        .as_str()
        .expect("Ana")
        .to_owned();
    let patched = reqwest::Client::new()
        .patch(format!("{}/tenants/acme/scim/v2/Users/{ana}", server.base))
        .bearer_auth(&directory)
        .header("content-type", "application/scim+json")
        .body(
            json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{ "op": "replace", "value": { "active": false } }]
            })
            .to_string(),
        )
        .send()
        .await
        .expect("response");
    assert_eq!(patched.status(), StatusCode::OK);

    // The acceptance: her refresh token stops working at once, and so do
    // her access token and her session.
    let after = token(
        &server,
        "acme",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", &id),
        ],
    )
    .await;
    assert_eq!(after.status, StatusCode::BAD_REQUEST);
    assert_eq!(after.body["error"], "invalid_grant");
    assert_eq!(
        userinfo_status(&server, "acme", &access).await,
        StatusCode::UNAUTHORIZED
    );
    let (sessions, grants): (Vec<String>, Vec<String>) = (
        sqlx::query_scalar("SELECT revocation_reason FROM session.session")
            .fetch_all(database.owner())
            .await
            .expect("sessions")
            .into_iter()
            .map(|reason: Option<String>| reason.unwrap_or_default())
            .collect(),
        sqlx::query_scalar("SELECT revocation_reason FROM oauth.authorization_grant")
            .fetch_all(database.owner())
            .await
            .expect("grants")
            .into_iter()
            .map(|reason: Option<String>| reason.unwrap_or_default())
            .collect(),
    );
    assert_eq!(sessions, ["deprovisioned"], "the session ended");
    assert_eq!(grants, ["deprovisioned"], "the grant was revoked");
    let status: String = sqlx::query_scalar("SELECT status FROM identity.\"user\"")
        .fetch_one(database.owner())
        .await
        .expect("Ana");
    assert_eq!(status, "deactivated");
}

const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

/// An agent of the tenant, and its client allowed client credentials and
/// token exchange from Payroll's audience to itself. Answers the agent and
/// the client and SPIFFE identifiers.
async fn agent_with_a_client(
    database: &TestDatabase,
    tenant: &Tenant,
) -> (hodor_kernel::UserId, (String, String)) {
    let agent = IdentityService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgUserRepository),
        Arc::new(SystemClock),
    )
    .create(
        &tenant.context,
        CreateUser {
            kind: UserKind::Agent,
            identifiers: Vec::new(),
            profile: Profile::default(),
            confirmed: true,
        },
        Caller::system(),
    )
    .await
    .expect("an agent")
    .id();
    let mut settings = ClientSettings::new(
        "Assistant",
        ClientType::Confidential,
        vec![GrantType::ClientCredentials, GrantType::TokenExchange],
        Vec::new(),
    );
    settings.allowed_scopes = vec!["payroll:read".to_owned()];
    support::spiffe::trust(database, &tenant.context).await;
    let id = support::spiffe::id(agent);
    settings.spiffe_id = Some(hodor_oauth::api::SpiffeId::parse(&id).expect("SPIFFE ID"));
    settings.authentication_method = hodor_oauth::api::AuthenticationMethod::SpiffeJwt;
    settings.principal = Some(agent);
    settings.exchange_rules = vec![hodor_oauth::api::ExchangeRule {
        subject_audience: AUDIENCE.to_owned(),
        audience: AUDIENCE.to_owned(),
    }];
    let (client, secret) = tenant
        .applications
        .create_client(
            &tenant.context,
            CreateClient {
                application_id: tenant.application,
                client_type: ClientType::Confidential,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    assert!(secret.is_none());
    (agent, (client.id().to_string(), id))
}

fn exchange_form<'a>(
    subject: &'a str,
    actor: &'a str,
    extra: &[(&'a str, &'a str)],
) -> Vec<(&'a str, &'a str)> {
    let mut pairs = vec![
        ("grant_type", TOKEN_EXCHANGE),
        ("subject_token", subject),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor),
        ("actor_token_type", ACCESS_TOKEN_TYPE),
    ];
    pairs.extend_from_slice(extra);
    pairs
}

#[tokio::test]
async fn an_agent_holds_a_persons_token_on_their_behalf_until_it_may_no_longer_act() {
    let database = TestDatabase::start().await;
    let tenant = tenant(&database, "acme").await;
    let server = server(&database).await;
    let (web, secret) = client(
        &tenant,
        ClientType::Confidential,
        AuthenticationMethod::ClientSecretBasic,
    )
    .await;
    let secret = secret.expect("a secret");
    let web_id = web.to_string();
    let mut browser = Browser::not_following(&server);
    browser.sign_in("acme", "ana@example.com", PASSWORD).await;
    let code = code(&mut browser, "acme", web).await;
    let person = token(
        &server,
        "acme",
        Some((&web_id, &secret)),
        &redeem(&code, &[]),
    )
    .await;
    assert_eq!(person.status, StatusCode::OK, "{}", person.body);
    let subject = person.body["access_token"]
        .as_str()
        .expect("a token")
        .to_owned();
    let ana = claims_of(&subject)["sub"].clone();

    let (agent, agent_client) = agent_with_a_client(&database, &tenant).await;
    let pair = (agent_client.0.as_str(), agent_client.1.as_str());
    let own = token(
        &server,
        "acme",
        Some(pair),
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_eq!(own.status, StatusCode::OK, "{}", own.body);
    let actor = own.body["access_token"]
        .as_str()
        .expect("a token")
        .to_owned();

    // The exchange: the person's token, held by the agent.
    let exchanged = token(
        &server,
        "acme",
        Some(pair),
        &exchange_form(&subject, &actor, &[("audience", AUDIENCE)]),
    )
    .await;
    assert_eq!(exchanged.status, StatusCode::OK, "{}", exchanged.body);
    assert_eq!(exchanged.body["issued_token_type"], ACCESS_TOKEN_TYPE);
    assert_eq!(exchanged.body["scope"], "payroll:read");
    assert!(exchanged.body.get("refresh_token").is_none());
    let held = exchanged.body["access_token"]
        .as_str()
        .expect("a token")
        .to_owned();
    let said = claims_of(&held);
    assert_eq!(said["sub"], ana);
    assert_eq!(said["aud"], AUDIENCE);
    assert_eq!(said["client_id"], agent_client.0.as_str());
    assert_eq!(
        said["act"],
        json!({ "sub": agent.to_string(), "principal_kind": "agent" })
    );
    assert!(said.get("principal_kind").is_none());
    let introspected =
        ask_about(&server, "acme", "introspect", (pair.0, Some(pair.1)), &held).await;
    assert_eq!(introspected.body["act"]["sub"], agent.to_string());

    // A wider scope and another audience are refused.
    for (extra, error) in [
        (
            &[("audience", AUDIENCE), ("scope", "payroll:read openid")][..],
            "invalid_scope",
        ),
        (
            &[("audience", "urn:example:elsewhere")][..],
            "invalid_target",
        ),
    ] {
        let refused = token(
            &server,
            "acme",
            Some(pair),
            &exchange_form(&subject, &actor, extra),
        )
        .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert_eq!(refused.body["error"], error);
    }

    // The exchange is in the record of what happened, with its chain.
    let (payload,): (Value,) = sqlx::query_as(
        "SELECT payload FROM platform.outbox WHERE event_type = 'oauth.token_exchanged'",
    )
    .fetch_one(database.owner())
    .await
    .expect("the event");
    assert_eq!(payload["actors"], json!([agent.to_string()]));
    assert_eq!(payload["subject_id"], ana);
    assert!(!payload.to_string().contains(&held), "never the token");

    // Once the agent may no longer act, what it holds stops at once.
    IdentityService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgUserRepository),
        Arc::new(SystemClock),
    )
    .deactivate(&tenant.context, agent, Caller::system())
    .await
    .expect("deactivated");
    assert!(!is_active(&server, "acme", (pair.0, Some(pair.1)), &held).await);
    let refused = token(
        &server,
        "acme",
        Some(pair),
        &exchange_form(&subject, &actor, &[("audience", AUDIENCE)]),
    )
    .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
}

#[tokio::test]
async fn an_exchanged_token_keeps_the_organization_only_while_the_person_is_a_member() {
    let database = TestDatabase::start().await;
    let tenant = tenant(&database, "acme").await;
    let server = server(&database).await;
    let clock = Arc::new(SystemClock);
    let organizations = OrganizationService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgOrganizationRepository),
        Arc::new(PgInvitationRepository),
        Arc::new(PgUserRepository),
        clock.clone(),
    );
    let initech = organizations
        .create(&tenant.context, "Initech", None, Caller::system())
        .await
        .expect("organization")
        .id();
    let ana = IdentityService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgUserRepository),
        clock,
    )
    .find_by_login(&tenant.context, "ana@example.com")
    .await
    .expect("lookup")
    .expect("ana")
    .id();
    organizations
        .add_member(
            &tenant.context,
            initech,
            ana,
            BTreeSet::new(),
            Caller::system(),
        )
        .await
        .expect("member");
    let (web, secret) = client(
        &tenant,
        ClientType::Confidential,
        AuthenticationMethod::ClientSecretBasic,
    )
    .await;
    let secret = secret.expect("a secret");
    let web_id = web.to_string();
    let mut browser = Browser::not_following(&server);
    browser.sign_in("acme", "ana@example.com", PASSWORD).await;
    let initech_id = initech.to_string();
    let code = code_with(
        &mut browser,
        "acme",
        web,
        &[("organization", initech_id.as_str())],
    )
    .await;
    let person = token(
        &server,
        "acme",
        Some((&web_id, &secret)),
        &redeem(&code, &[]),
    )
    .await;
    assert_eq!(person.status, StatusCode::OK, "{}", person.body);
    let subject = person.body["access_token"]
        .as_str()
        .expect("a token")
        .to_owned();
    assert_eq!(claims_of(&subject)["org_id"], initech_id.as_str());

    let (_, agent_client) = agent_with_a_client(&database, &tenant).await;
    let pair = (agent_client.0.as_str(), agent_client.1.as_str());
    let own = token(
        &server,
        "acme",
        Some(pair),
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_eq!(own.status, StatusCode::OK, "{}", own.body);
    let actor = own.body["access_token"]
        .as_str()
        .expect("a token")
        .to_owned();

    // The token the agent holds is still for the organization the person
    // signed in for, and carries no groups.
    let exchanged = token(
        &server,
        "acme",
        Some(pair),
        &exchange_form(&subject, &actor, &[("audience", AUDIENCE)]),
    )
    .await;
    assert_eq!(exchanged.status, StatusCode::OK, "{}", exchanged.body);
    let said = claims_of(exchanged.body["access_token"].as_str().expect("a token"));
    assert_eq!(said["org_id"], initech_id.as_str());
    assert!(said.get("groups").is_none());

    // Once the person leaves the organization, the exchange is refused.
    organizations
        .remove_member(&tenant.context, initech, ana, Caller::system())
        .await
        .expect("removed");
    let refused = token(
        &server,
        "acme",
        Some(pair),
        &exchange_form(&subject, &actor, &[("audience", AUDIENCE)]),
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.body["error"], "invalid_request");
}

/// The claims of a token, read without checking it.
fn claims_of(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("a payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url")).expect("JSON")
}

/// An introspection answer as it came, to a request that sends `accept`:
/// its status, its headers and its body as text.
async fn introspect_accepting(
    server: &Server,
    slug: &str,
    client: (&str, &str),
    token: &str,
    accept: Option<&str>,
) -> (StatusCode, reqwest::header::HeaderMap, String) {
    let (id, secret) = client;
    let mut request = reqwest::Client::new()
        .post(format!("{}/tenants/{slug}/oauth2/introspect", server.base))
        .header("content-type", "application/x-www-form-urlencoded")
        .header(
            "authorization",
            format!("Basic {}", STANDARD.encode(format!("{id}:{secret}"))),
        )
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([("token", token)])
                .finish(),
        );
    if let Some(accept) = accept {
        request = request.header("accept", accept);
    }
    let response = request.send().await.expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    (status, headers, response.text().await.expect("body"))
}

/// The claims of a signed introspection answer, checked by a library of
/// its own against the tenant's key set as it is published now: its
/// header names `typ` `token-introspection+jwt`, `algorithm` and a key of
/// the set; `iss` is the tenant's issuer and `aud` the caller.
async fn checked_introspection(
    server: &Server,
    slug: &str,
    answer: &str,
    algorithm: Algorithm,
    caller: &str,
) -> Value {
    let header = decode_header(answer).expect("a JSON Web Token");
    assert_eq!(header.typ.as_deref(), Some("token-introspection+jwt"));
    assert_eq!(header.alg, algorithm);
    let keys: JwkSet = reqwest::get(format!("{}/tenants/{slug}/oauth2/jwks", server.base))
        .await
        .expect("key set")
        .json()
        .await
        .expect("JSON");
    let kid = header.kid.expect("kid");
    let jwk = keys.find(&kid).expect("the key that signed is published");
    let mut validation = Validation::new(algorithm);
    validation.set_audience(&[caller]);
    validation.set_issuer(&[issuer(slug)]);
    validation.set_required_spec_claims(&["iss", "aud", "iat"]);
    validation.validate_exp = false;
    let claims = decode::<Value>(
        answer,
        &DecodingKey::from_jwk(jwk).expect("key"),
        &validation,
    )
    .unwrap_or_else(|error| panic!("the answer checks: {error}"))
    .claims;
    // Nothing about the token at the top: it is all inside.
    for absent in ["exp", "sub", "jti", "active", "client_id", "scope"] {
        assert!(claims.get(absent).is_none(), "{absent}");
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let iat = claims["iat"].as_u64().expect("iat");
    assert!(iat.abs_diff(now) < 60, "iat is when the answer was made");
    // A library checking an access token or an ID token refuses it.
    let mut strict = Validation::new(algorithm);
    strict.set_audience(&[caller]);
    assert!(
        decode::<Value>(answer, &DecodingKey::from_jwk(jwk).expect("key"), &strict).is_err(),
        "no exp: never taken for a token"
    );
    claims
}

#[tokio::test]
async fn a_resource_server_asks_for_a_signed_introspection_answer_and_checks_it_with_the_key_set() {
    let database = TestDatabase::start().await;
    let acme = tenant(&database, "acme").await;
    let algorithms = [
        (IdTokenAlgorithm::Es256, Algorithm::ES256),
        (IdTokenAlgorithm::Rs256, Algorithm::RS256),
        (IdTokenAlgorithm::Ps256, Algorithm::PS256),
        (IdTokenAlgorithm::EdDsa, Algorithm::EdDSA),
    ];
    let mut clients = Vec::new();
    for (algorithm, library) in algorithms {
        let (id, secret) = client_configured(
            &acme,
            ClientType::Confidential,
            AuthenticationMethod::ClientSecretBasic,
            vec![GrantType::ClientCredentials],
            |settings| settings.introspection_algorithm = algorithm,
        )
        .await;
        clients.push((id.to_string(), secret.expect("a secret"), library));
    }
    let server = server(&database).await;

    for (id, secret, library) in &clients {
        let caller = (id.as_str(), secret.as_str());
        let issued = token(
            &server,
            "acme",
            Some(caller),
            &[("grant_type", "client_credentials")],
        )
        .await;
        assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
        let access = issued.body["access_token"].as_str().expect("access");

        // Without asking, the plain answer, as before.
        let (status, headers, plain) =
            introspect_accepting(&server, "acme", caller, access, None).await;
        assert_eq!(status, StatusCode::OK, "{plain}");
        assert!(
            headers["content-type"]
                .to_str()
                .expect("text")
                .starts_with("application/json")
        );
        let plain: Value = serde_json::from_str(&plain).expect("JSON");
        assert_eq!(plain["active"], true);

        // Asked for, the same answer signed, whatever else `Accept` names.
        for accept in [
            "application/token-introspection+jwt",
            "application/json, application/token-introspection+jwt;q=0.5",
        ] {
            let (status, headers, signed) =
                introspect_accepting(&server, "acme", caller, access, Some(accept)).await;
            assert_eq!(status, StatusCode::OK, "{accept}: {signed}");
            assert_eq!(
                headers["content-type"],
                "application/token-introspection+jwt"
            );
            assert_eq!(headers["cache-control"], "no-store");
            assert_eq!(headers["pragma"], "no-cache");
            let claims = checked_introspection(&server, "acme", &signed, *library, id).await;
            assert_eq!(claims["token_introspection"], plain, "{accept}");
        }

        // A token that is not active is answered signed too, and says
        // nothing more.
        for presented in ["not-a-token", "hodor_rt_unknown"] {
            let (status, _, signed) = introspect_accepting(
                &server,
                "acme",
                caller,
                presented,
                Some("application/token-introspection+jwt"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{signed}");
            let claims = checked_introspection(&server, "acme", &signed, *library, id).await;
            assert_eq!(claims["token_introspection"], json!({"active": false}));
        }
    }

    // Any other `Accept` is answered JSON, never refused.
    let (id, secret, _) = &clients[0];
    let caller = (id.as_str(), secret.as_str());
    let issued = token(
        &server,
        "acme",
        Some(caller),
        &[("grant_type", "client_credentials")],
    )
    .await;
    let access = issued.body["access_token"].as_str().expect("access");
    for accept in [
        "application/json",
        "*/*",
        "application/jwt",
        "application/token-introspection+jwt;q=0",
    ] {
        let (status, _, body) =
            introspect_accepting(&server, "acme", caller, access, Some(accept)).await;
        assert_eq!(status, StatusCode::OK, "{accept}");
        let body: Value = serde_json::from_str(&body).unwrap_or_else(|_| panic!("{accept}: JSON"));
        assert_eq!(body["active"], true, "{accept}");
    }

    // A refusal stays JSON, even for a caller that asked for a signature.
    let (status, headers, body) = introspect_accepting(
        &server,
        "acme",
        (id, "not-its-secret"),
        access,
        Some("application/token-introspection+jwt"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        headers["content-type"]
            .to_str()
            .expect("text")
            .starts_with("application/json")
    );
    let body: Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(body["error"], "invalid_client");
}

/// The settings of the caller of the encrypted introspection test.
fn introspecting(encryption: Option<EncryptionChoice>) -> ClientSettings {
    let mut settings = ClientSettings::new(
        "Payroll",
        ClientType::Confidential,
        vec![GrantType::ClientCredentials],
        Vec::new(),
    );
    settings.authentication_method = AuthenticationMethod::ClientSecretBasic;
    settings.allowed_scopes = vec!["openid".to_owned(), "payroll:read".to_owned()];
    settings.introspection_encryption = encryption;
    settings
}

#[tokio::test]
async fn a_resource_server_asks_for_its_introspection_answer_encrypted_and_opens_it() {
    let database = TestDatabase::start().await;
    let acme = tenant(&database, "acme").await;
    let (client, secret) = client_configured(
        &acme,
        ClientType::Confidential,
        AuthenticationMethod::ClientSecretBasic,
        vec![GrantType::ClientCredentials],
        |_| {},
    )
    .await;
    let secret = secret.expect("a secret");
    // Its key on P-256 for encryption, whose private half is kept here.
    let receiving =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .expect("key")
            .as_ref()
            .to_vec();
    let point = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &receiving)
        .expect("pair")
        .public_key()
        .as_ref()
        .to_vec();
    acme.applications
        .add_client_key(
            &acme.context,
            client,
            &json!({
                "kty": "EC", "crv": "P-256", "kid": "receiving", "use": "enc",
                "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
            })
            .to_string(),
            Caller::system(),
        )
        .await
        .expect("a key for encryption");
    let choice = EncryptionChoice::parse("introspection_encrypted_response", Some("ECDH-ES"), None)
        .expect("read");
    acme.applications
        .change_client(
            &acme.context,
            client,
            introspecting(choice),
            Caller::system(),
        )
        .await
        .expect("its introspection answers encrypted");
    let server = server(&database).await;
    let id = client.to_string();
    let caller = (id.as_str(), secret.as_str());
    let issued = token(
        &server,
        "acme",
        Some(caller),
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let access = issued.body["access_token"].as_str().expect("access");

    // Without asking for a JSON Web Token, the plain answer, as before.
    let (status, _, plain) = introspect_accepting(&server, "acme", caller, access, None).await;
    assert_eq!(status, StatusCode::OK, "{plain}");
    let plain: Value = serde_json::from_str(&plain).expect("JSON");
    assert_eq!(plain["active"], true);

    // Asked for, the signed answer nested in an encryption to its key,
    // opened by `josekit` and checked against the tenant's key set.
    let (status, headers, encrypted) = introspect_accepting(
        &server,
        "acme",
        caller,
        access,
        Some("application/token-introspection+jwt"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{encrypted}");
    assert_eq!(
        headers["content-type"],
        "application/token-introspection+jwt"
    );
    assert_eq!(encrypted.split('.').count(), 5, "encrypted: {encrypted}");
    let (inside, header) = josekit::jwe::deserialize_compact(
        &encrypted,
        &josekit::jwe::ECDH_ES
            .decrypter_from_der(&receiving)
            .expect("key"),
    )
    .expect("josekit opens it");
    assert_eq!(header.algorithm(), Some("ECDH-ES"));
    assert_eq!(header.content_encryption(), Some("A128CBC-HS256"));
    assert_eq!(header.key_id(), Some("receiving"));
    assert_eq!(header.content_type(), Some("JWT"), "a signed token inside");
    let signed = String::from_utf8(inside).expect("text");
    let claims = checked_introspection(&server, "acme", &signed, Algorithm::ES256, &id).await;
    assert_eq!(claims["token_introspection"], plain);

    // Stored with `RSA-OAEP`, which no key of the client fits: `500`,
    // never the signed answer alone nor the JSON one.
    sqlx::query(
        "UPDATE oauth.client SET introspection_encrypted_response_alg = 'RSA-OAEP'
         WHERE id = $1::uuid",
    )
    .bind(&id)
    .execute(database.owner())
    .await
    .expect("changed in storage");
    let (status, headers, body) = introspect_accepting(
        &server,
        "acme",
        caller,
        access,
        Some("application/token-introspection+jwt"),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(
        headers["content-type"]
            .to_str()
            .expect("text")
            .starts_with("application/json")
    );
    let body: Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(body["error"], "server_error");
    assert!(body.get("active").is_none(), "nothing about the token");
}
