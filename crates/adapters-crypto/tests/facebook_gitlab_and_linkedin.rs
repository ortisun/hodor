//! The relying party against providers shaped like LinkedIn, a
//! self-managed GitLab instance and Facebook's Graph interface: their
//! descriptions, their addresses, their tokens and their answers as their
//! documentation writes them, with real keys, real signatures and a real
//! HMAC. Nothing reaches any of them.

use hodor_adapters_crypto::testing::{SigningKey, TestProvider};
use hodor_adapters_crypto::{AwsLcHmacSha256, AwsLcVerifier, OsRandom, Sha256Digest};
use hodor_federation::api::{
    Alias, FACEBOOK_GRAPH_VERSION, FacebookClient, HmacSha256, IdentityProvider, OpenIdClient,
    ProviderKind, ProviderSettings, VerifiedIdentity,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::{
    DomainError, HttpClient, HttpMethod, HttpRequest, HttpResponse, SealedSecret, Secret, Timestamp,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const NOW: i64 = 1_800_000_000;
const LINKEDIN: &str = "https://www.linkedin.com";
const LINKEDIN_ISSUER: &str = "https://www.linkedin.com/oauth";
const LINKEDIN_CLIENT: &str = "86abcdefghij12";
const GITLAB: &str = "https://code.example.com/gitlab";
const GITLAB_CLIENT: &str = "3f1c0a7e2b9d4e6f8a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071";
const REDIRECT: &str = "https://hodor.example.com/tenants/acme/account/providers/linkedin/callback";
const SECRET: &str = "the-secret";
/// The name of the provider's signing key, as LinkedIn names its keys.
const KID: &str = "d929668a-bab1-4c69-9598-4373149723ff";

fn provider(alias: &str, kind: ProviderKind, issuer: &str, client_id: &str) -> IdentityProvider {
    IdentityProvider::create(
        Alias::parse(alias).expect("alias"),
        kind,
        ProviderSettings {
            display_name: "Provider".to_owned(),
            issuer: issuer.to_owned(),
            client_id: client_id.to_owned(),
            scopes: ProviderSettings::default_scopes_for(kind),
            creates_users: ProviderSettings::creates_users_by_default(kind),
            trusts_email: false,
            automatic_linking_domains: Vec::new(),
            directory: None,
            saml: None,
            apple: None,
            microsoft: None,
            custom_attributes: Default::default(),
            precedence: Default::default(),
            group_mappings: Vec::new(),
            on_disable: Default::default(),
        },
        SealedSecret::from_stored(vec![1]),
        &[],
        Timestamp::UNIX_EPOCH,
    )
    .expect("a provider")
}

/// LinkedIn's description, as it serves it: the issuer under `/oauth`, no
/// way of presenting a secret named, pairwise subjects.
fn linkedin_description() -> Value {
    json!({
        "issuer": LINKEDIN_ISSUER,
        "authorization_endpoint": format!("{LINKEDIN}/oauth/v2/authorization"),
        "token_endpoint": format!("{LINKEDIN}/oauth/v2/accessToken"),
        "userinfo_endpoint": "https://api.linkedin.com/v2/userinfo",
        "jwks_uri": format!("{LINKEDIN}/oauth/openid/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["pairwise"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile", "email"],
        "claims_supported": ["iss", "aud", "iat", "exp", "sub", "name", "given_name", "family_name", "picture", "email", "email_verified", "locale"],
    })
}

/// A self-managed GitLab instance's description, under its path.
fn gitlab_description() -> Value {
    json!({
        "issuer": GITLAB,
        "authorization_endpoint": format!("{GITLAB}/oauth/authorize"),
        "token_endpoint": format!("{GITLAB}/oauth/token"),
        "revocation_endpoint": format!("{GITLAB}/oauth/revoke"),
        "userinfo_endpoint": format!("{GITLAB}/oauth/userinfo"),
        "jwks_uri": format!("{GITLAB}/oauth/discovery/keys"),
        "scopes_supported": ["api", "read_user", "openid", "profile", "email"],
        "response_types_supported": ["code"],
        "response_modes_supported": ["query", "fragment", "form_post"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "sub_legacy", "name", "nickname", "preferred_username", "given_name", "family_name", "email", "email_verified", "website", "profile", "picture", "groups", "groups_direct"],
        "code_challenge_methods_supported": ["plain", "S256"],
    })
}

struct World {
    provider: TestProvider,
    client: OpenIdClient,
    key: SigningKey,
}

fn world(origin: &str, issuer: &str, description: Value, keys: Value) -> World {
    let key = SigningKey::rsa();
    let provider = TestProvider::at(origin, issuer, description, &[]);
    let mut published = key.published(KID);
    if let (Value::Object(published), Value::Object(more)) = (&mut published, keys) {
        published.extend(more);
    }
    provider.publish_raw(json!({ "keys": [published] }));
    let client = OpenIdClient::new(
        Arc::new(provider.clone()),
        Arc::new(AwsLcVerifier),
        Arc::new(Sha256Digest),
        Arc::new(OsRandom),
        Arc::new(FixedClock::at(
            Timestamp::from_unix_timestamp(NOW).expect("a time"),
        )),
    );
    World {
        provider,
        client,
        key,
    }
}

/// LinkedIn's world: its key set names neither `use` nor `alg`.
fn linkedin_world() -> World {
    let world = world(LINKEDIN, LINKEDIN_ISSUER, linkedin_description(), json!({}));
    let mut bare = world.key.published(KID);
    if let Value::Object(fields) = &mut bare {
        fields.remove("use");
    }
    world.provider.publish_raw(json!({ "keys": [bare] }));
    world
}

/// An ID token of LinkedIn's: no nonce, a pairwise subject.
fn linkedin_claims() -> Value {
    json!({
        "iss": LINKEDIN_ISSUER,
        "aud": LINKEDIN_CLIENT,
        "iat": NOW - 5,
        "exp": NOW + 3600,
        "sub": "782bbtaQ",
        "name": "John Doe",
        "given_name": "John",
        "family_name": "Doe",
        "picture": "https://media.licdn-ei.com/dms/image/C5F03AQHqK8v7tB1HCQ/profile-displayphoto-shrink_100_100/0/",
        "locale": "en-US",
        "email": "doe@email.com",
        "email_verified": true,
    })
}

/// An ID token of GitLab's, for a person of `email_verified`.
fn gitlab_claims(nonce: &str, email_verified: bool) -> Value {
    json!({
        "iss": GITLAB,
        "sub": "583231",
        "aud": GITLAB_CLIENT,
        "exp": NOW + 120,
        "iat": NOW - 1,
        "auth_time": NOW - 30,
        "nonce": nonce,
        "sub_legacy": "2bc6a6a7ab1d1e8a2b0c4f4a0e9d0c3b7f1e2d3c4b5a69788796a5b4c3d2e1f0",
        "name": "Ana Silva",
        "nickname": "ana",
        "preferred_username": "ana",
        "email": "ana@example.com",
        "email_verified": email_verified,
        "profile": "https://code.example.com/gitlab/ana",
        "picture": "https://code.example.com/gitlab/uploads/-/system/user/avatar/583231/avatar.png",
        "groups_direct": ["platform", "platform/identity"],
    })
}

impl World {
    async fn sign_in(
        &self,
        configured: &IdentityProvider,
        token: impl FnOnce(&Self, &str) -> String,
    ) -> Result<VerifiedIdentity, DomainError> {
        let request = self
            .client
            .begin(configured, REDIRECT)
            .await
            .expect("begin");
        self.provider
            .answer_code("the-code", &token(self, &request.nonce));
        self.client
            .finish(
                configured,
                &Secret::new(SECRET.to_owned()),
                REDIRECT,
                "the-code",
                &request.code_verifier,
                &request.nonce,
            )
            .await
    }

    fn signed(&self, claims: &Value) -> String {
        self.key.token(&json!({"alg": "RS256", "kid": KID}), claims)
    }

    fn token_request(&self) -> HttpRequest {
        self.provider
            .requests()
            .into_iter()
            .rfind(|request| request.method == HttpMethod::Post)
            .expect("the code was exchanged")
    }
}

fn form(request: &HttpRequest) -> HashMap<String, String> {
    form_urlencoded::parse(request.body.as_deref().unwrap_or_default())
        .into_owned()
        .collect()
}

fn refused(result: Result<VerifiedIdentity, DomainError>, reason: &str) {
    let error = result.expect_err(reason);
    assert_eq!(error.code(), "federation.identity_not_verified", "{reason}");
    assert!(
        error.detail().is_some_and(|detail| detail.contains(reason)),
        "{reason}: {:?}",
        error.detail()
    );
}

#[tokio::test]
async fn a_linkedin_member_signs_in_with_linkedins_quirks_and_only_those() {
    let world = linkedin_world();
    let configured = provider(
        "linkedin",
        ProviderKind::LinkedIn,
        LINKEDIN_ISSUER,
        LINKEDIN_CLIENT,
    );
    let request = world
        .client
        .begin(&configured, REDIRECT)
        .await
        .expect("begin");
    assert!(
        request
            .url
            .starts_with("https://www.linkedin.com/oauth/v2/authorization?"),
        "{}",
        request.url
    );
    assert!(
        !request.url.contains("code_challenge"),
        "LinkedIn is sent no PKCE"
    );
    assert!(request.url.contains("nonce="), "the nonce is still sent");
    assert!(request.url.contains("scope=openid+email+profile"));

    world
        .provider
        .answer_code("the-code", &world.signed(&linkedin_claims()));
    let identity = world
        .client
        .finish(
            &configured,
            &Secret::new(SECRET.to_owned()),
            REDIRECT,
            "the-code",
            &request.code_verifier,
            &request.nonce,
        )
        .await
        .expect("a token without the nonce, straight from LinkedIn");
    assert_eq!(identity.subject.expose(), "782bbtaQ");
    assert_eq!(identity.email.as_deref(), Some("doe@email.com"));
    assert!(identity.email_verified);
    assert_eq!(identity.name.as_deref(), Some("John Doe"));
    assert_eq!(identity.locale.as_deref(), Some("en-US"));
    assert_eq!(identity.claims.given_name.as_deref(), Some("John"));

    // The secret goes in the body, though the description names no
    // method, and no verifier goes with it.
    let exchanged = world.token_request();
    assert_eq!(
        exchanged.url,
        "https://www.linkedin.com/oauth/v2/accessToken"
    );
    assert!(
        !exchanged
            .headers
            .iter()
            .any(|(name, _)| name == "authorization"),
        "no Authorization header"
    );
    let sent = form(&exchanged);
    assert_eq!(sent["client_id"], LINKEDIN_CLIENT);
    assert_eq!(sent["client_secret"], SECRET);
    assert!(!sent.contains_key("code_verifier"));
}

#[tokio::test]
async fn a_linkedin_token_with_another_nonce_or_issuer_is_refused() {
    let world = linkedin_world();
    let configured = provider(
        "linkedin",
        ProviderKind::LinkedIn,
        LINKEDIN_ISSUER,
        LINKEDIN_CLIENT,
    );
    // A nonce that is there must be this request's.
    refused(
        world
            .sign_in(&configured, |world, _| {
                let mut claims = linkedin_claims();
                claims["nonce"] = json!("another-request");
                world.signed(&claims)
            })
            .await,
        "not issued for this request",
    );
    // The issuer LinkedIn's guide names is not the one it serves.
    refused(
        world
            .sign_in(&configured, |world, _| {
                let mut claims = linkedin_claims();
                claims["iss"] = json!(LINKEDIN);
                world.signed(&claims)
            })
            .await,
        "another issuer",
    );
    // Every other check holds: another audience, another signer.
    refused(
        world
            .sign_in(&configured, |world, _| {
                let mut claims = linkedin_claims();
                claims["aud"] = json!("another-client");
                world.signed(&claims)
            })
            .await,
        "not issued for this client",
    );
    refused(
        world
            .sign_in(&configured, |_, _| {
                SigningKey::rsa().token(&json!({"alg": "RS256", "kid": KID}), &linkedin_claims())
            })
            .await,
        "does not verify",
    );
    // An address without LinkedIn's word is not vouched for.
    let unvouched = world
        .sign_in(&configured, |world, _| {
            let mut claims = linkedin_claims();
            claims
                .as_object_mut()
                .expect("claims")
                .remove("email_verified");
            world.signed(&claims)
        })
        .await
        .expect("signed in");
    assert!(!unvouched.email_verified);
}

#[tokio::test]
async fn an_openid_connect_provider_never_accepts_linkedins_quirks() {
    // The same answers, to a provider of the kind `openid_connect`.
    let world = linkedin_world();
    let configured = provider(
        "linkedin",
        ProviderKind::OpenIdConnect,
        LINKEDIN_ISSUER,
        LINKEDIN_CLIENT,
    );
    refused(
        world
            .sign_in(&configured, |world, _| world.signed(&linkedin_claims()))
            .await,
        "not issued for this request",
    );
    let exchanged = world.token_request();
    assert!(form(&exchanged).contains_key("code_verifier"));
    assert!(
        exchanged
            .headers
            .iter()
            .any(|(name, value)| name == "authorization" && value.starts_with("Basic ")),
        "the header, the specification's default"
    );
}

#[tokio::test]
async fn a_person_of_a_self_managed_gitlab_under_a_path_signs_in_by_their_number() {
    let world = world(
        "https://code.example.com",
        GITLAB,
        gitlab_description(),
        json!({"alg": "RS256"}),
    );
    let configured = provider("gitlab", ProviderKind::OpenIdConnect, GITLAB, GITLAB_CLIENT);
    let identity = world
        .sign_in(&configured, |world, nonce| {
            world.signed(&gitlab_claims(nonce, true))
        })
        .await
        .expect("signed in");
    assert_eq!(identity.subject.expose(), "583231");
    assert_eq!(identity.email.as_deref(), Some("ana@example.com"));
    assert!(identity.email_verified);
    assert_eq!(identity.claims.nickname.as_deref(), Some("ana"));
    assert_eq!(
        identity.claims.profile.as_deref(),
        Some("https://code.example.com/gitlab/ana")
    );
    assert!(
        identity.custom.is_empty(),
        "no group comes from a provider unless an administrator names a claim"
    );
    assert_eq!(
        world.provider.requests()[0].url,
        "https://code.example.com/gitlab/.well-known/openid-configuration",
        "the description is under the instance's path"
    );
    let exchanged = world.token_request();
    assert_eq!(exchanged.url, format!("{GITLAB}/oauth/token"));
    assert!(form(&exchanged).contains_key("code_verifier"), "PKCE");

    // An address the instance did not confirm is not vouched for.
    let unconfirmed = world
        .sign_in(&configured, |world, nonce| {
            world.signed(&gitlab_claims(nonce, false))
        })
        .await
        .expect("signed in");
    assert!(!unconfirmed.email_verified);
    // GitLab puts the nonce in its tokens, and it is checked.
    refused(
        world
            .sign_in(&configured, |world, _| {
                world.signed(&gitlab_claims("another-request", true))
            })
            .await,
        "not issued for this request",
    );
}

/// Facebook, as far as Hodor talks to it: the code exchanged for a token,
/// and the Graph interface's user, given only with that token and its
/// proof.
#[derive(Clone, Default)]
struct FakeFacebook {
    requests: Arc<Mutex<Vec<HttpRequest>>>,
    person: Arc<Mutex<Value>>,
}

const FACEBOOK_TOKEN: &str = "EAAGm0PX4ZCpsBAKmJx";

fn answer(status: u16, body: &Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: body.to_string().into_bytes(),
    }
}

fn proof_of(token: &str) -> String {
    HmacSha256::mac(&AwsLcHmacSha256, SECRET.as_bytes(), token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[async_trait::async_trait]
impl HttpClient for FakeFacebook {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, DomainError> {
        self.requests
            .lock()
            .expect("requests")
            .push(request.clone());
        let graph = format!("https://graph.facebook.com/{FACEBOOK_GRAPH_VERSION}");
        let (path, query) = request.url.split_once('?').unwrap_or((&request.url, ""));
        let query: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        Ok(if path == format!("{graph}/oauth/access_token") {
            let sent = form(&request);
            // The code alone is checked here, so that a wrong secret is
            // found out by the proof below.
            if sent.get("code").map(String::as_str) == Some("facebook-code") {
                answer(
                    200,
                    &json!({"access_token": FACEBOOK_TOKEN, "token_type": "bearer", "expires_in": 5_183_944}),
                )
            } else {
                answer(
                    400,
                    &json!({"error": {"message": "Invalid verification code format.", "type": "OAuthException", "code": 100}}),
                )
            }
        } else if path == format!("{graph}/me") {
            let bearer = request.headers.iter().any(|(name, value)| {
                name == "authorization" && *value == format!("Bearer {FACEBOOK_TOKEN}")
            });
            if bearer && query.get("appsecret_proof") == Some(&proof_of(FACEBOOK_TOKEN)) {
                answer(200, &self.person.lock().expect("person"))
            } else {
                answer(
                    400,
                    &json!({"error": {"message": "Invalid appsecret_proof provided in the API argument", "type": "GraphMethodException", "code": 100}}),
                )
            }
        } else {
            answer(
                404,
                &json!({"error": {"message": "Unknown path", "type": "OAuthException", "code": 803}}),
            )
        })
    }
}

fn facebook_provider(custom: &[(&str, &str)]) -> IdentityProvider {
    let mut configured = provider(
        "facebook",
        ProviderKind::Facebook,
        "https://www.facebook.com",
        "1234567890123456",
    );
    if !custom.is_empty() {
        let mut settings = configured.snapshot().settings.clone();
        settings.custom_attributes = custom
            .iter()
            .map(|(name, field)| ((*name).to_owned(), (*field).to_owned()))
            .collect();
        configured = IdentityProvider::create(
            Alias::parse("facebook").expect("alias"),
            ProviderKind::Facebook,
            settings,
            SealedSecret::from_stored(vec![1]),
            &[],
            Timestamp::UNIX_EPOCH,
        )
        .expect("a provider");
    }
    configured
}

#[tokio::test]
async fn a_facebook_user_is_known_by_their_application_scoped_identifier_and_never_by_an_address() {
    let facebook = FakeFacebook::default();
    *facebook.person.lock().expect("person") = json!({
        "id": "10158392012345678",
        "name": "Ana Silva",
        "email": "ana@example.com",
        "birthday": "08/31/1990",
    });
    let client = FacebookClient::new(
        Arc::new(facebook.clone()),
        Arc::new(OsRandom),
        Arc::new(AwsLcHmacSha256),
    );
    let configured = facebook_provider(&[("birthday", "birthday")]);
    let redirect = "https://hodor.example.com/tenants/acme/account/providers/facebook/callback";

    let request = client.begin_marked(&configured, redirect, "");
    let (address, query) = request.url.split_once('?').expect("a query");
    assert_eq!(
        address,
        format!("https://www.facebook.com/{FACEBOOK_GRAPH_VERSION}/dialog/oauth")
    );
    let query: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    assert_eq!(query["client_id"], "1234567890123456");
    assert_eq!(query["redirect_uri"], redirect);
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["scope"], "public_profile,email");
    assert_eq!(query["state"], request.state);
    assert!(!query.contains_key("nonce") && !query.contains_key("code_challenge"));

    let identity = client
        .finish(
            &configured,
            &Secret::new(SECRET.to_owned()),
            redirect,
            "facebook-code",
        )
        .await
        .expect("signed in");
    assert_eq!(identity.subject.expose(), "10158392012345678");
    assert_eq!(identity.email.as_deref(), Some("ana@example.com"));
    assert!(
        !identity.email_verified,
        "Facebook never says it checked an address"
    );
    assert_eq!(identity.name.as_deref(), Some("Ana Silva"));
    assert_eq!(identity.custom.get("birthday"), Some(&json!("08/31/1990")));

    let requests = facebook.requests.lock().expect("requests").clone();
    // The secret is posted in a form, never written in an address.
    assert_eq!(requests[0].method, HttpMethod::Post);
    assert!(!requests[0].url.contains(SECRET));
    assert_eq!(form(&requests[0])["client_secret"], SECRET);
    // The person's fields, with those the custom attributes name.
    assert!(
        requests[1]
            .url
            .contains("fields=id%2Cname%2Cemail%2Cbirthday"),
        "{}",
        requests[1].url
    );
    assert!(
        requests
            .iter()
            .all(|request| !request.url.contains(FACEBOOK_TOKEN))
    );
}

#[tokio::test]
async fn facebook_refusing_the_code_or_saying_no_identifier_signs_nobody_in() {
    let facebook = FakeFacebook::default();
    let client = FacebookClient::new(
        Arc::new(facebook.clone()),
        Arc::new(OsRandom),
        Arc::new(AwsLcHmacSha256),
    );
    let configured = facebook_provider(&[]);
    let finish = |code: &'static str, secret: &'static str| {
        let (client, configured) = (client.clone(), configured.clone());
        async move {
            client
                .finish(
                    &configured,
                    &Secret::new(secret.to_owned()),
                    "https://hodor.example.com/callback",
                    code,
                )
                .await
        }
    };
    refused(finish("stolen-code", SECRET).await, "OAuthException");
    // A proof made with another secret is refused by the Graph interface.
    refused(
        finish("facebook-code", "another-secret").await,
        "answered who the person is with status 400",
    );
    for person in [
        json!({"name": "Ana Silva"}),
        json!({"id": "ana.silva", "name": "Ana Silva"}),
        json!({"id": 10_158_392_012_345_678_u64}),
    ] {
        *facebook.person.lock().expect("person") = person;
        refused(finish("facebook-code", SECRET).await, "did not say who");
    }
}
