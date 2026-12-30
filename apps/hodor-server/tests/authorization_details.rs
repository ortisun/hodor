//! Rich authorization requests on the real server binary against a real
//! database: a client asks for a payment, the consent page shows it in the
//! administrator's words with the client's values, and the token response
//! and the access token carry what the person agreed to.

use hodor_adapters_crypto::{
    Argon2Parameters, Argon2idHasher, HashingLimits, LocalKeyProvider, OsRandom, SecretKeys,
    Sha256Digest,
};
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgApplicationStore, PgAuthorizationDetailsTypeStore, PgClientStore, PgKeyStore,
    PgPasswordStore, PgResourceServerStore, PgTenantDirectory, PgTenantRepository,
    PgUserRepository,
};
use hodor_credential::api::{CredentialService, NewPassword, PasswordRules};
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_kernel::{Caller, Secret, SystemClock, TenantContext};
use hodor_keys::api::{KeyAlgorithm, KeyService, RotationPolicy};
use hodor_oauth::api::{
    ApplicationPorts, ApplicationService, ApplicationSettings, AuthorizationDetailsTypeSettings,
    ClientId, ClientSettings, ClientType, CreateClient, CreateResourceServer, GrantType,
    LanguageDisplay, RegisterAuthorizationDetailsType, ResourceServerSettings, ScopeDefinition,
    TypeDisplay, s256_challenge,
};
use hodor_tenant::api::{CreateTenant, TenantService};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

mod support;
use support::{Browser, MEMORY_KIBIBYTES, PASSES, Server, start_server_with};

const PASSWORD: &str = "correct horse battery staple";
const REDIRECT: &str = "https://shop.example.com/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const AUDIENCE: &str = "https://api.payments.example.com";
/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";

async fn person(units: &TestDatabase, tenant: &TenantContext, email: &str) {
    let clock = Arc::new(SystemClock);
    let user = IdentityService::new(
        Arc::new(units.app().clone()),
        Arc::new(PgUserRepository),
        clock.clone(),
    )
    .create(
        tenant,
        CreateUser {
            kind: UserKind::Human,
            identifiers: vec![(IdentifierKind::Email, email.to_owned())],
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
        Arc::new(units.app().clone()),
        Arc::new(PgPasswordStore),
        Arc::new(hasher),
        clock,
    )
    .set_password(
        tenant,
        user,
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
}

/// A tenant with Ana, who has a password, an active signing key, and a
/// third-party application whose resource server has the type
/// `payment_initiation`, with a public client that may ask for it. Returns
/// the client.
async fn tenant(database: &TestDatabase) -> ClientId {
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
            slug: "acme".to_owned(),
            display_name: "acme".to_owned(),
            open_registration: false,
            system: false,
        },
        Caller::system(),
    )
    .await
    .expect("tenant");
    let context = TenantContext::assume(created.id());
    person(database, &context, "ana@example.com").await;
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
    })
    .with_authorization_details_types(Arc::new(PgAuthorizationDetailsTypeStore));
    let application = applications
        .create_application(
            &context,
            ApplicationSettings {
                name: "Shop".to_owned(),
                first_party: false,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    let resource_server = applications
        .create_resource_server(
            &context,
            CreateResourceServer {
                application_id: application.id(),
                audience: AUDIENCE.to_owned(),
                settings: ResourceServerSettings {
                    name: "Payments".to_owned(),
                    scopes: vec![ScopeDefinition {
                        name: "payments:initiate".to_owned(),
                        description: "Initiate payments".to_owned(),
                    }],
                },
            },
            Caller::system(),
        )
        .await
        .expect("resource server");
    applications
        .register_authorization_details_type(
            &context,
            RegisterAuthorizationDetailsType {
                resource_server_id: resource_server.id(),
                type_name: "payment_initiation".to_owned(),
                settings: payment_settings(),
            },
            Caller::system(),
        )
        .await
        .expect("a type of authorization details");
    let mut settings = ClientSettings::new(
        "Shop web",
        ClientType::Public,
        vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
        vec![REDIRECT.to_owned()],
    );
    settings.allowed_scopes = vec![
        "openid".to_owned(),
        "offline_access".to_owned(),
        "payments:initiate".to_owned(),
    ];
    settings.authorization_details_types = vec!["payment_initiation".to_owned()];
    let (client, _) = applications
        .create_client(
            &context,
            CreateClient {
                application_id: application.id(),
                client_type: ClientType::Public,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    client.id()
}

/// A payment: a schema that bounds every member a summary names, and the
/// words of the consent page in both languages.
fn payment_settings() -> AuthorizationDetailsTypeSettings {
    AuthorizationDetailsTypeSettings {
        display: TypeDisplay::new(BTreeMap::from([
            (
                "en".to_owned(),
                LanguageDisplay {
                    name: "Payment".to_owned(),
                    summary: "Pay {/instructedAmount/amount} {/instructedAmount/currency} to \
                              {/creditorName}"
                        .to_owned(),
                },
            ),
            (
                "pt-BR".to_owned(),
                LanguageDisplay {
                    name: "Pagamento".to_owned(),
                    summary: "Pagar {/instructedAmount/amount} {/instructedAmount/currency} a \
                              {/creditorName}"
                        .to_owned(),
                },
            ),
        ])),
        schema: json!({
            "type": "object",
            "required": ["instructedAmount", "creditorName"],
            "properties": {
                "instructedAmount": {
                    "type": "object",
                    "required": ["currency", "amount"],
                    "properties": {
                        "currency": { "enum": ["EUR", "USD"] },
                        "amount": {
                            "type": "string",
                            "pattern": "^[0-9]{1,10}\\.[0-9]{2}$",
                            "maxLength": 13
                        }
                    },
                    "additionalProperties": false
                },
                "creditorName": { "type": "string", "maxLength": 100 }
            },
            "additionalProperties": false
        }),
    }
}

fn a_payment(amount: &str) -> Value {
    json!([{
        "type": "payment_initiation",
        "instructedAmount": { "currency": "EUR", "amount": amount },
        "creditorName": "Merchant A"
    }])
}

async fn server(database: &TestDatabase) -> Server {
    start_server_with(database, &[("HODOR_SECRET_KEYS", ROOT_KEY)]).await
}

fn authorize(client_id: ClientId, scope: &str, details: &Value) -> String {
    let challenge = s256_challenge(VERIFIER, &Sha256Digest);
    let client_id = client_id.to_string();
    let details = details.to_string();
    let pairs: Vec<(&str, &str)> = vec![
        ("response_type", "code"),
        ("client_id", &client_id),
        ("redirect_uri", REDIRECT),
        ("scope", scope),
        ("state", "the state"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("authorization_details", &details),
    ];
    format!(
        "/tenants/acme/oauth2/authorize?{}",
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish()
    )
}

/// The parameters a redirect to the client carries.
fn sent_back(location: &str) -> BTreeMap<String, String> {
    let (address, query) = location.split_once('?').expect("a query");
    assert_eq!(address, REDIRECT, "sent to the registered address only");
    form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect()
}

async fn token(server: &Server, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
    let response = reqwest::Client::new()
        .post(format!("{}/tenants/acme/oauth2/token", server.base))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs(pairs)
                .finish(),
        )
        .send()
        .await
        .expect("response");
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

fn claims_of(token: &str) -> Value {
    use base64::Engine as _;
    let payload = token.split('.').nth(1).expect("a payload");
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("base64url"),
    )
    .expect("JSON")
}

#[tokio::test]
async fn a_person_agrees_to_a_payment_and_the_access_token_carries_it() {
    let database = TestDatabase::start().await;
    let client_id = tenant(&database).await;
    let server = server(&database).await;

    // Discovery names the types the tenant has.
    let discovery: Value = reqwest::get(format!(
        "{}/tenants/acme/.well-known/openid-configuration",
        server.base
    ))
    .await
    .expect("response")
    .json()
    .await
    .expect("JSON");
    assert_eq!(
        discovery["authorization_details_types_supported"],
        json!(["payment_initiation"]),
        "{discovery}"
    );

    let mut browser = Browser::not_following(&server);
    let (_, body) = browser.sign_in("acme", "ana@example.com", PASSWORD).await;
    assert_eq!(body["status"], "completed");

    // A detail its type's schema refuses goes back to the client.
    let (status, location, _) = browser
        .navigate(
            Method::GET,
            &authorize(client_id, "openid", &a_payment("a lot")),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND);
    let refused = sent_back(&location.expect("a redirect"));
    assert_eq!(
        refused["error"], "invalid_authorization_details",
        "{refused:?}"
    );

    // The consent page shows the payment in the administrator's words,
    // with the client's values apart.
    let payment = a_payment("123.50");
    let (status, location, _) = browser
        .navigate(Method::GET, &authorize(client_id, "openid", &payment), None)
        .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location.as_deref(), Some("/tenants/acme/account/consent"));
    let (status, question) = browser
        .send(Method::GET, "/tenants/acme/interaction/consent", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{question}");
    let shown = &question["authorization_details"];
    assert_eq!(shown[0]["type"], "payment_initiation", "{question}");
    assert_eq!(shown[0]["resource_server"], "Payments");
    assert_eq!(shown[0]["display"]["en"]["name"], "Payment");
    assert_eq!(
        shown[0]["display"]["en"]["summary"],
        json!([
            { "text": "Pay " }, { "value": "123.50" }, { "text": " " }, { "value": "EUR" },
            { "text": " to " }, { "value": "Merchant A" }
        ])
    );
    assert_eq!(shown[0]["display"]["pt-BR"]["name"], "Pagamento");
    let members = shown[0]["members"].as_array().expect("members");
    assert!(members.contains(&json!({ "pointer": "/creditorName", "value": "Merchant A" })));
    assert!(members.contains(&json!({ "pointer": "/instructedAmount/amount", "value": "123.50" })));

    let (status, answer) = browser
        .send(
            Method::POST,
            "/tenants/acme/interaction/consent",
            Some(json!({ "decision": "allow" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, location, _) = browser
        .navigate(Method::GET, "/tenants/acme/oauth2/authorize/resume", None)
        .await;
    assert_eq!(status, StatusCode::FOUND);
    let answer = sent_back(&location.expect("a redirect"));
    let code = answer.get("code").expect("a code");

    // The token response and the access token carry the payment, and the
    // access token is for the payment's resource server.
    let client = client_id.to_string();
    let (status, tokens) = token(
        &server,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
            ("client_id", &client),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["authorization_details"], payment);
    let claims = claims_of(tokens["access_token"].as_str().expect("an access token"));
    assert_eq!(claims["authorization_details"], payment, "{claims}");
    let audiences = match &claims["aud"] {
        Value::Array(audiences) => audiences.clone(),
        one => vec![one.clone()],
    };
    assert!(audiences.contains(&json!(AUDIENCE)), "{claims}");

    // The details are asked again each time: what was agreed to before is
    // not a payment agreed to now.
    let (status, location, _) = browser
        .navigate(Method::GET, &authorize(client_id, "openid", &payment), None)
        .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location.as_deref(), Some("/tenants/acme/account/consent"));
}

#[tokio::test]
async fn a_type_the_client_may_not_ask_for_is_refused_like_an_unknown_one() {
    let database = TestDatabase::start().await;
    let client_id = tenant(&database).await;
    let server = server(&database).await;
    let mut browser = Browser::not_following(&server);
    let (_, body) = browser.sign_in("acme", "ana@example.com", PASSWORD).await;
    assert_eq!(body["status"], "completed");

    let mut descriptions = Vec::new();
    for details in [
        json!([{ "type": "account_information" }]),
        json!({ "type": "payment_initiation" }),
        json!("not a list"),
    ] {
        let (status, location, _) = browser
            .navigate(Method::GET, &authorize(client_id, "openid", &details), None)
            .await;
        assert_eq!(status, StatusCode::FOUND);
        let refused = sent_back(&location.expect("a redirect"));
        assert_eq!(
            refused["error"], "invalid_authorization_details",
            "{refused:?}"
        );
        descriptions.push(refused.get("error_description").cloned());
    }
    assert!(descriptions.iter().all(Option::is_some));
}
