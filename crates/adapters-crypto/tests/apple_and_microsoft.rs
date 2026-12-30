//! The relying party against providers shaped like Microsoft's identity
//! platform for several organizations and like Sign in with Apple: their
//! descriptions, their addresses and their tokens as they write them, with
//! real keys and real signatures. Nothing reaches either.

use hodor_adapters_crypto::testing::{SigningKey, TestProvider};
use hodor_adapters_crypto::{AwsLcVerifier, OsRandom, Sha256Digest};
use hodor_federation::api::{
    Alias, AppleSettings, IdentityProvider, MicrosoftSettings, OpenIdClient,
    PERSONAL_ACCOUNTS_TENANT, ProviderKind, ProviderSettings, VerifiedIdentity,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::{DomainError, SealedSecret, Secret, Timestamp};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

const NOW: i64 = 1_800_000_000;
const MICROSOFT: &str = "https://login.microsoftonline.com";
const ORGANIZATIONS: &str = "https://login.microsoftonline.com/organizations/v2.0";
const COMMON: &str = "https://login.microsoftonline.com/common/v2.0";
const TEMPLATE: &str = "https://login.microsoftonline.com/{tenantid}/v2.0";
const CONTOSO: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const FABRIKAM: &str = "3c2d1e0f-5a4b-4c51-8d0e-2b7a0193f1e4";
const ELSEWHERE: &str = "0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9";
const MICROSOFT_CLIENT: &str = "6731de76-14a6-49ae-97bc-6eba6914391e";
const APPLE: &str = "https://appleid.apple.com";
const APPLE_CLIENT: &str = "com.example.signin";
const REDIRECT: &str =
    "https://hodor.example.com/tenants/acme/account/providers/microsoft/callback";
const FORM_POST: &str =
    "https://hodor.example.com/tenants/acme/interaction/sign-in/providers/apple/form-post";

fn settings(issuer: &str, client_id: &str, kind: ProviderKind) -> ProviderSettings {
    ProviderSettings {
        display_name: "Provider".to_owned(),
        issuer: issuer.to_owned(),
        client_id: client_id.to_owned(),
        scopes: ProviderSettings::default_scopes_for(kind),
        creates_users: true,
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
    }
}

fn microsoft(issuer: &str, allowed: &[&str], any_tenant: bool) -> IdentityProvider {
    let mut settings = settings(issuer, MICROSOFT_CLIENT, ProviderKind::Microsoft);
    settings.microsoft = Some(MicrosoftSettings {
        allowed_tenants: allowed.iter().map(|&tenant| tenant.to_owned()).collect(),
        any_tenant,
    });
    IdentityProvider::create(
        Alias::parse("microsoft").expect("alias"),
        ProviderKind::Microsoft,
        settings,
        SealedSecret::from_stored(vec![1]),
        &[],
        Timestamp::UNIX_EPOCH,
    )
    .expect("a Microsoft provider")
}

fn apple() -> IdentityProvider {
    let mut settings = settings(APPLE, APPLE_CLIENT, ProviderKind::Apple);
    settings.apple = Some(AppleSettings {
        team_id: "A1B2C3D4E5".to_owned(),
        key_id: "KEY1234567".to_owned(),
    });
    IdentityProvider::create(
        Alias::parse("apple").expect("alias"),
        ProviderKind::Apple,
        settings,
        SealedSecret::from_stored(vec![1]),
        &[],
        Timestamp::UNIX_EPOCH,
    )
    .expect("an Apple provider")
}

/// Microsoft's description for `issuer`, as it writes it: the issuer is a
/// template, and the endpoints are not below it.
fn microsoft_description(segment: &str) -> Value {
    json!({
        "issuer": TEMPLATE,
        "authorization_endpoint": format!("{MICROSOFT}/{segment}/oauth2/v2.0/authorize"),
        "token_endpoint": format!("{MICROSOFT}/{segment}/oauth2/v2.0/token"),
        "jwks_uri": format!("{MICROSOFT}/{segment}/discovery/v2.0/keys"),
        "response_modes_supported": ["query", "fragment", "form_post"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "private_key_jwt", "client_secret_basic"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "nonce", "tid", "email", "name"],
        "tenant_region_scope": null,
    })
}

/// Apple's description, as it writes it.
fn apple_description() -> Value {
    json!({
        "issuer": APPLE,
        "authorization_endpoint": format!("{APPLE}/auth/authorize"),
        "token_endpoint": format!("{APPLE}/auth/token"),
        "jwks_uri": format!("{APPLE}/auth/keys"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query", "fragment", "form_post"],
        "subject_types_supported": ["pairwise"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "email", "name"],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
        "claims_supported": ["aud", "email", "email_verified", "exp", "iat", "is_private_email", "iss", "nonce", "nonce_supported", "real_user_status", "sub", "transfer_sub"],
    })
}

struct World {
    provider: TestProvider,
    client: OpenIdClient,
    key: SigningKey,
}

fn world(origin: &str, issuer: &str, description: Value) -> World {
    let key = SigningKey::rsa();
    let provider = TestProvider::at(origin, issuer, description, &[("key-1", &key)]);
    let clock = Arc::new(FixedClock::at(
        Timestamp::from_unix_timestamp(NOW).expect("a time"),
    ));
    let client = OpenIdClient::new(
        Arc::new(provider.clone()),
        Arc::new(AwsLcVerifier),
        Arc::new(Sha256Digest),
        Arc::new(OsRandom),
        clock,
    );
    World {
        provider,
        client,
        key,
    }
}

/// An ID token of the Microsoft identity platform, version 2.0, of a
/// person of `tenant`.
fn microsoft_claims(tenant: &str, nonce: &str) -> Value {
    json!({
        "ver": "2.0",
        "iss": format!("{MICROSOFT}/{tenant}/v2.0"),
        "sub": "AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ",
        "aud": MICROSOFT_CLIENT,
        "exp": NOW + 3600,
        "iat": NOW - 5,
        "nbf": NOW - 5,
        "name": "Ana Silva",
        "preferred_username": "ana@contoso.example",
        "oid": "00000000-0000-0000-66f3-3332eca7ea81",
        "email": "ana@contoso.example",
        "tid": tenant,
        "nonce": nonce,
        "aio": "Df2UVXL1ix!lMCWMSOJBcFatzcGfvFGhjKv8q5g0x732dR5MB5BisvGQO7YWByjd8iQDLq!eGbIDakyp5mnOrcdqHeYSnltepQmRp6AIZ8jY",
    })
}

impl World {
    async fn sign_in(
        &self,
        configured: &IdentityProvider,
        redirect: &str,
        token: impl FnOnce(&Self, &str) -> String,
    ) -> Result<VerifiedIdentity, DomainError> {
        let request = self
            .client
            .begin(configured, redirect)
            .await
            .expect("begin");
        self.provider
            .answer_code("the-code", &token(self, &request.nonce));
        self.client
            .finish(
                configured,
                &Secret::new("the-secret".to_owned()),
                redirect,
                "the-code",
                &request.code_verifier,
                &request.nonce,
            )
            .await
    }

    async fn microsoft_sign_in(
        &self,
        configured: &IdentityProvider,
        change: impl FnOnce(&mut Value),
        tenant: &str,
    ) -> Result<VerifiedIdentity, DomainError> {
        self.sign_in(configured, REDIRECT, |world, nonce| {
            let mut claims = microsoft_claims(tenant, nonce);
            change(&mut claims);
            world.key.token(
                &json!({"typ": "JWT", "alg": "RS256", "kid": "key-1"}),
                &claims,
            )
        })
        .await
    }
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
async fn a_person_of_an_allowed_organization_signs_in_as_that_organizations_subject() {
    let world = world(
        MICROSOFT,
        ORGANIZATIONS,
        microsoft_description("organizations"),
    );
    let configured = microsoft(ORGANIZATIONS, &[CONTOSO, FABRIKAM], false);
    let identity = world
        .microsoft_sign_in(&configured, |_| {}, CONTOSO)
        .await
        .expect("signed in");
    assert_eq!(
        identity.subject.expose(),
        format!("{CONTOSO}/AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ")
    );
    assert_eq!(identity.email.as_deref(), Some("ana@contoso.example"));
    assert!(
        !identity.email_verified,
        "Microsoft says nothing of the address unless asked for `xms_edov`"
    );
    // The same person of another allowed organization is another subject.
    let other = world
        .microsoft_sign_in(&configured, |_| {}, FABRIKAM)
        .await
        .expect("signed in");
    assert_ne!(other.subject, identity.subject);
}

#[tokio::test]
async fn an_organization_that_is_not_allowed_is_refused() {
    let world = world(
        MICROSOFT,
        ORGANIZATIONS,
        microsoft_description("organizations"),
    );
    let configured = microsoft(ORGANIZATIONS, &[CONTOSO], false);
    refused(
        world
            .microsoft_sign_in(&configured, |_| {}, ELSEWHERE)
            .await,
        "does not let in",
    );
    // Personal accounts never come in through `organizations`, even with
    // any organization let in.
    let anyone = microsoft(ORGANIZATIONS, &[], true);
    refused(
        world
            .microsoft_sign_in(&anyone, |_| {}, PERSONAL_ACCOUNTS_TENANT)
            .await,
        "does not let in",
    );
    assert!(
        world
            .microsoft_sign_in(&anyone, |_| {}, ELSEWHERE)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_token_is_accepted_only_from_the_issuer_of_its_own_organization() {
    let world = world(
        MICROSOFT,
        ORGANIZATIONS,
        microsoft_description("organizations"),
    );
    let configured = microsoft(ORGANIZATIONS, &[CONTOSO, FABRIKAM], false);
    // The issuer of another allowed organization than the token's own.
    refused(
        world
            .microsoft_sign_in(
                &configured,
                |claims| claims["iss"] = json!(format!("{MICROSOFT}/{FABRIKAM}/v2.0")),
                CONTOSO,
            )
            .await,
        "its own Microsoft tenant",
    );
    for issuer in [
        json!(TEMPLATE),
        json!(ORGANIZATIONS),
        json!(format!("https://sts.windows.net/{CONTOSO}/")),
        json!(format!("{MICROSOFT}/{CONTOSO}/v2.0/")),
        json!(format!("https://evil.example/{CONTOSO}/v2.0")),
        Value::Null,
    ] {
        refused(
            world
                .microsoft_sign_in(
                    &configured,
                    |claims| claims["iss"] = issuer.clone(),
                    CONTOSO,
                )
                .await,
            "its own Microsoft tenant",
        );
    }
    for tenant in [
        Value::Null,
        json!(CONTOSO.to_uppercase()),
        json!("contoso.onmicrosoft.com"),
        json!(7),
    ] {
        refused(
            world
                .microsoft_sign_in(
                    &configured,
                    |claims| claims["tid"] = tenant.clone(),
                    CONTOSO,
                )
                .await,
            "names no Microsoft tenant",
        );
    }
}

#[tokio::test]
async fn a_description_that_does_not_name_the_template_is_not_used() {
    for issuer in [
        json!(ORGANIZATIONS),
        json!(format!("{MICROSOFT}/{CONTOSO}/v2.0")),
        json!("https://login.microsoftonline.com/{tenantid}/v2.0/"),
        json!("https://evil.example/{tenantid}/v2.0"),
    ] {
        let mut description = microsoft_description("organizations");
        description["issuer"] = issuer.clone();
        let world = world(MICROSOFT, ORGANIZATIONS, description);
        let configured = microsoft(ORGANIZATIONS, &[CONTOSO], false);
        let error = world
            .client
            .begin(&configured, REDIRECT)
            .await
            .expect_err("not used");
        assert_eq!(error.code(), "federation.provider_unavailable", "{issuer}");
    }
    // An OpenID Connect provider of `organizations` is never usable: its
    // description names a template, not its issuer.
    let world = world(
        MICROSOFT,
        ORGANIZATIONS,
        microsoft_description("organizations"),
    );
    let plain = IdentityProvider::create(
        Alias::parse("entra").expect("alias"),
        ProviderKind::OpenIdConnect,
        settings(ORGANIZATIONS, MICROSOFT_CLIENT, ProviderKind::OpenIdConnect),
        SealedSecret::from_stored(vec![1]),
        &[],
        Timestamp::UNIX_EPOCH,
    )
    .expect("provider");
    let error = world
        .client
        .begin(&plain, REDIRECT)
        .await
        .expect_err("not used");
    assert_eq!(error.code(), "federation.provider_unavailable");
}

#[tokio::test]
async fn personal_accounts_come_in_through_common_when_allowed() {
    let world = world(MICROSOFT, COMMON, microsoft_description("common"));
    let configured = microsoft(COMMON, &[PERSONAL_ACCOUNTS_TENANT], false);
    let identity = world
        .microsoft_sign_in(&configured, |_| {}, PERSONAL_ACCOUNTS_TENANT)
        .await
        .expect("signed in");
    assert!(
        identity
            .subject
            .expose()
            .starts_with(PERSONAL_ACCOUNTS_TENANT)
    );
}

#[tokio::test]
async fn an_address_is_vouched_for_only_when_microsoft_says_its_domain_is_the_organizations() {
    let world = world(
        MICROSOFT,
        ORGANIZATIONS,
        microsoft_description("organizations"),
    );
    let configured = microsoft(ORGANIZATIONS, &[], true);
    for (claim, value, vouched) in [
        ("xms_edov", json!(true), true),
        ("email_verified", json!(true), true),
        ("xms_edov", json!("true"), false),
        ("xms_edov", json!(1), false),
        ("xms_edov", json!(false), false),
        ("email_verified", json!("true"), false),
    ] {
        let identity = world
            .microsoft_sign_in(&configured, |claims| claims[claim] = value.clone(), CONTOSO)
            .await
            .expect("signed in");
        assert_eq!(identity.email_verified, vouched, "{claim} {value}");
    }
}

#[tokio::test]
async fn apple_is_asked_for_a_form_post_without_a_challenge() {
    let world = world(APPLE, APPLE, apple_description());
    let request = world
        .client
        .begin(&apple(), FORM_POST)
        .await
        .expect("begin");
    let query: HashMap<String, String> =
        form_urlencoded::parse(request.url.split_once('?').expect("a query").1.as_bytes())
            .into_owned()
            .collect();
    assert!(
        request
            .url
            .starts_with("https://appleid.apple.com/auth/authorize?")
    );
    assert_eq!(query["response_mode"], "form_post");
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["scope"], "name email");
    assert_eq!(query["redirect_uri"], FORM_POST);
    assert_eq!(query["client_id"], APPLE_CLIENT);
    assert!(!query.contains_key("code_challenge"));
    assert!(request.code_verifier.expose().is_empty());
}

/// An ID token as Apple writes one.
fn apple_claims(nonce: &str) -> Value {
    json!({
        "iss": APPLE,
        "aud": APPLE_CLIENT,
        "exp": NOW + 600,
        "iat": NOW - 5,
        "sub": "001234.5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d.1234",
        "nonce": nonce,
        "c_hash": "kGfCNg2eLKgSs3mtKfz0lw",
        "email": "abc123xyz@privaterelay.appleid.com",
        "email_verified": "true",
        "is_private_email": "true",
        "auth_time": NOW - 10,
        "nonce_supported": true,
        "real_user_status": 2,
    })
}

#[tokio::test]
async fn apples_token_is_checked_as_any_and_its_text_true_vouches() {
    let world = world(APPLE, APPLE, apple_description());
    let configured = apple();
    let identity = world
        .sign_in(&configured, FORM_POST, |world, nonce| {
            world.key.token(
                &json!({"kid": "key-1", "alg": "RS256"}),
                &apple_claims(nonce),
            )
        })
        .await
        .expect("signed in");
    assert_eq!(
        identity.subject.expose(),
        "001234.5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d.1234"
    );
    assert_eq!(
        identity.email.as_deref(),
        Some("abc123xyz@privaterelay.appleid.com"),
        "the relay address is the person's address"
    );
    assert!(identity.email_verified);
    // The secret is sent in the body, and no verifier.
    let exchange = world
        .provider
        .requests()
        .into_iter()
        .find(|request| request.url == "https://appleid.apple.com/auth/token")
        .expect("the exchange");
    let form: HashMap<String, String> =
        form_urlencoded::parse(exchange.body.as_deref().unwrap_or_default())
            .into_owned()
            .collect();
    assert_eq!(form["client_secret"], "the-secret");
    assert_eq!(form["client_id"], APPLE_CLIENT);
    assert_eq!(form["redirect_uri"], FORM_POST);
    assert!(!form.contains_key("code_verifier"));
    assert!(
        exchange
            .headers
            .iter()
            .all(|(name, _)| !name.eq_ignore_ascii_case("authorization"))
    );

    // Its nonce, issuer, audience and signature hold as for any token.
    let other = world
        .sign_in(&configured, FORM_POST, |world, _| {
            world.key.token(
                &json!({"kid": "key-1", "alg": "RS256"}),
                &apple_claims("another-request"),
            )
        })
        .await;
    refused(other, "not issued for this request");
    let other = world
        .sign_in(&configured, FORM_POST, |world, nonce| {
            let mut claims = apple_claims(nonce);
            claims["iss"] = json!("https://appleid.apple.com/");
            world
                .key
                .token(&json!({"kid": "key-1", "alg": "RS256"}), &claims)
        })
        .await;
    refused(other, "another issuer");
    let other = world
        .sign_in(&configured, FORM_POST, |_, nonce| {
            SigningKey::rsa().token(
                &json!({"kid": "key-1", "alg": "RS256"}),
                &apple_claims(nonce),
            )
        })
        .await;
    refused(other, "does not verify");
    for (value, vouched) in [
        (json!(true), true),
        (json!("false"), false),
        (json!("TRUE"), false),
    ] {
        let identity = world
            .sign_in(&configured, FORM_POST, |world, nonce| {
                let mut claims = apple_claims(nonce);
                claims["email_verified"] = value.clone();
                world
                    .key
                    .token(&json!({"kid": "key-1", "alg": "RS256"}), &claims)
            })
            .await
            .expect("signed in");
        assert_eq!(identity.email_verified, vouched, "{value}");
    }
}
