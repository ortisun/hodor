//! An operator-approved HTTPS identifier for an existing public MCP client.
//! A document can narrow the registration, never add grants or redirects.

use axum::Extension;
use hodor_kernel::{HttpClient, HttpRequest, HttpResponse, TenantContext, TenantId};
use hodor_oauth::api::{ApplicationService, ClientId, ClientType, GrantType};
use serde::Deserialize;
use std::sync::Arc;

const MAX_BYTES: usize = 16 * 1024;
const SCOPES: [&str; 2] = ["mcp:identity", "mcp:check"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    tenant_id: TenantId,
    client_id: ClientId,
    document_url: String,
}

/// Trusted bindings, scoped to the immutable tenant identifier.
#[derive(Clone)]
pub struct ClientDocuments {
    bindings: Arc<[Binding]>,
    applications: ApplicationService,
    http: Arc<dyn HttpClient>,
}

fn permitted_url(value: &str) -> bool {
    if value.len() > 2048
        || !value.starts_with("https://")
        || value.contains(['@', '#', '?', '\\', '%'])
    {
        return false;
    }
    let Ok(uri) = value.parse::<axum::http::Uri>() else {
        return false;
    };
    uri.host().is_some_and(|host| !host.is_empty())
        && uri.path().len() > 1
        && !uri.path().split('/').any(|part| matches!(part, "." | ".."))
}

fn bindings(json: &str) -> Result<Arc<[Binding]>, &'static str> {
    let rows: Vec<Binding> = serde_json::from_str(json)
        .map_err(|_| "expected an array of tenant_id, client_id and document_url bindings")?;
    if rows.len() > 256 {
        return Err("at most 256 client documents may be bound");
    }
    for (i, row) in rows.iter().enumerate() {
        if !permitted_url(&row.document_url) {
            return Err("expected an HTTPS client document URL with a path");
        }
        if rows[..i].iter().any(|old| {
            old.tenant_id == row.tenant_id
                && (old.client_id == row.client_id || old.document_url == row.document_url)
        }) {
            return Err("each client and URL must be unique within its tenant");
        }
    }
    Ok(rows.into())
}

impl ClientDocuments {
    /// Parse explicit bindings. Use the guarded HTTP adapter with no
    /// development exceptions, redirects or credentials.
    ///
    /// # Errors
    /// Rejects unsafe URL syntax, duplicate bindings and invalid identifiers.
    pub fn new(
        json: &str,
        applications: ApplicationService,
        http: Arc<dyn HttpClient>,
    ) -> Result<Self, &'static str> {
        Ok(Self {
            bindings: bindings(json)?,
            applications,
            http,
        })
    }

    pub(crate) fn enabled(&self, tenant: &TenantContext) -> bool {
        self.bindings
            .iter()
            .any(|b| b.tenant_id == tenant.tenant_id())
    }

    async fn resolve(
        &self,
        tenant: &TenantContext,
        url: &str,
        redirect: &str,
        scope: Option<&str>,
    ) -> Option<ClientId> {
        let binding = self
            .bindings
            .iter()
            .find(|b| b.tenant_id == tenant.tenant_id() && b.document_url == url)?;
        let client = self
            .applications
            .client(tenant, binding.client_id)
            .await
            .ok()?;
        let settings = &client.snapshot().settings;
        if !client.is_enabled()
            || client.client_type() != ClientType::Public
            || settings.grant_types != [GrantType::AuthorizationCode]
            || !settings.require_pkce
            || !settings.redirect_uris.iter().any(|uri| uri == redirect)
            || settings
                .allowed_scopes
                .iter()
                .any(|s| !SCOPES.contains(&s.as_str()))
        {
            return None;
        }
        let mut request = HttpRequest::get(url);
        request
            .headers
            .push(("accept".into(), "application/json".into()));
        let response = self.http.send(request).await.ok()?;
        accepts(&response, url, redirect, scope).then_some(binding.client_id)
    }
}

#[derive(Deserialize)]
struct Document {
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: Option<String>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
    scope: Option<String>,
    #[serde(flatten)]
    other: serde_json::Map<String, serde_json::Value>,
}

fn accepts(response: &HttpResponse, url: &str, redirect: &str, scope: Option<&str>) -> bool {
    if response.status != 200
        || response.body.len() > MAX_BYTES
        || !response.header("content-type").is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
        })
    {
        return false;
    }
    let Ok(doc) = serde_json::from_slice::<Document>(&response.body) else {
        return false;
    };
    doc.client_id == url
        && !doc.client_name.trim().is_empty()
        && doc.client_name.len() <= 256
        && doc.redirect_uris.len() <= 32
        && doc.redirect_uris.iter().any(|r| r == redirect)
        && ![
            "client_secret",
            "client_secret_expires_at",
            "jwks",
            "jwks_uri",
            "software_statement",
        ]
        .iter()
        .any(|k| doc.other.contains_key(*k))
        && doc
            .token_endpoint_auth_method
            .as_deref()
            .is_none_or(|method| method == "none")
        && doc
            .token_endpoint_auth_methods_supported
            .is_none_or(|methods| methods == ["none"])
        && doc
            .grant_types
            .is_none_or(|grants| grants.iter().any(|g| g == "authorization_code"))
        && doc
            .response_types
            .is_none_or(|responses| responses.iter().any(|r| r == "code"))
        && scope.is_none_or(|requested| {
            requested.split(' ').all(|s| {
                SCOPES.contains(&s)
                    && doc
                        .scope
                        .as_ref()
                        .is_none_or(|allowed| allowed.split(' ').any(|a| a == s))
            })
        })
}

type Pairs = Vec<(String, String)>;

fn one<'a>(pairs: &'a Pairs, key: &str) -> Option<&'a str> {
    let mut values = pairs.iter().filter(|(name, _)| name == key);
    let value = values.next()?.1.as_str();
    values.next().is_none().then_some(value)
}

/// Normal OAuth clients keep the original parser, including its duplicate checks.
/// Bind a URL only for a plain authorization code request to this tenant's MCP resource.
pub(crate) async fn resolve(
    docs: Option<Extension<ClientDocuments>>,
    tenant: &TenantContext,
    issuer: &str,
    bytes: &[u8],
    token: bool,
) -> Option<Pairs> {
    let mut pairs: Pairs = form_urlencoded::parse(bytes).into_owned().collect();
    if !pairs
        .iter()
        .any(|(name, value)| name == "client_id" && value.starts_with("https://"))
    {
        return Some(pairs);
    }
    let Extension(docs) = docs?;
    let url = one(&pairs, "client_id")?;
    let redirect = one(&pairs, "redirect_uri")?;
    if one(&pairs, "resource")? != format!("{issuer}/mcp")
        || pairs.iter().any(|(name, _)| {
            matches!(
                name.as_str(),
                "request"
                    | "request_uri"
                    | "client_secret"
                    | "client_assertion"
                    | "authorization_details"
            )
        })
    {
        return None;
    }
    let scope = if token {
        if one(&pairs, "grant_type")? != "authorization_code"
            || one(&pairs, "code_verifier")?.is_empty()
            || one(&pairs, "code")?.is_empty()
        {
            return None;
        }
        None
    } else {
        if one(&pairs, "response_type")? != "code"
            || one(&pairs, "code_challenge_method")? != "S256"
            || one(&pairs, "code_challenge")?.is_empty()
        {
            return None;
        }
        Some(one(&pairs, "scope")?)
    };
    let id = docs.resolve(tenant, url, redirect, scope).await?;
    pairs.iter_mut().find(|(name, _)| name == "client_id")?.1 = id.to_string();
    Some(pairs)
}

impl std::fmt::Debug for ClientDocuments {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientDocuments")
            .field("count", &self.bindings.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hodor_kernel::{
        Caller, DomainError, Timestamp, clock::testing::FixedClock, random::testing::FakeDigest,
        uow::testing::InMemoryUnitOfWorkFactory,
    };
    use hodor_oauth::{
        api::{ApplicationPorts, ApplicationSettings, ClientSettings, CreateClient},
        testing::{DistinctRandom, InMemoryStores},
    };
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const URL: &str = "https://agent.example/client.json";
    const REDIRECT: &str = "https://agent.example/callback";
    const ISSUER: &str = "https://login.example/tenants/acme";

    fn response() -> HttpResponse {
        HttpResponse {
            status: 200,
            headers: vec![(
                "content-type".into(),
                "application/json; charset=utf-8".into(),
            )],
            body: json!({"client_id":URL,"client_name":"Desktop","redirect_uris":[REDIRECT],
        "token_endpoint_auth_method":"none","scope":"mcp:identity"})
            .to_string()
            .into_bytes(),
        }
    }

    #[test]
    fn rejects_unusable_urls_conflicting_bindings_and_invalid_or_overbroad_metadata() {
        for url in [
            "http://agent.example/doc",
            "https://agent.example/",
            "https://agent.example/a/../b",
            "https://agent.example/doc#fragment",
            "https://user@agent.example/doc",
            "https://agent.example/%2E/doc",
            "https://agent.example/a?b",
        ] {
            assert!(!permitted_url(url), "{url}");
        }
        let row = json!({"tenant_id":TenantId::generate(),"client_id":ClientId::generate(),"document_url":URL});
        assert!(bindings(&json!([row, row]).to_string()).is_err());
        let mut res = response();
        assert!(!accepts(&res, URL, REDIRECT, Some("mcp:check")));
        assert!(!accepts(&res, URL, "https://other.example", None));
        assert!(!accepts(
            &res,
            "https://other.example/client.json",
            REDIRECT,
            None
        ));
        res.status = 302;
        assert!(!accepts(&res, URL, REDIRECT, None));
        res.status = 200;
        res.headers.clear();
        assert!(!accepts(&res, URL, REDIRECT, None));
        for (key, value) in [
            ("client_secret", json!("secret")),
            ("jwks", json!({})),
            (
                "token_endpoint_auth_methods_supported",
                json!(["private_key_jwt"]),
            ),
            ("grant_types", json!(["client_credentials"])),
        ] {
            let mut res = response();
            let mut body: serde_json::Value = serde_json::from_slice(&res.body).expect("valid");
            body[key] = value;
            res.body = body.to_string().into_bytes();
            assert!(!accepts(&res, URL, REDIRECT, None), "{key}");
        }
        let mut large = response();
        large.body.resize(MAX_BYTES + 1, b' ');
        assert!(!accepts(&large, URL, REDIRECT, None));
    }

    #[derive(Default)]
    struct Server(AtomicUsize);
    #[async_trait::async_trait]
    impl HttpClient for Server {
        async fn send(&self, request: HttpRequest) -> Result<HttpResponse, DomainError> {
            assert_eq!(request.url, URL);
            assert!(request.body.is_none());
            assert_eq!(request.headers.len(), 1);
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(response())
        }
    }

    #[tokio::test]
    async fn url_is_checked_at_both_endpoints_and_never_fetched_for_another_tenant() {
        let tenant = TenantContext::assume(TenantId::generate());
        let stores = InMemoryStores::default();
        let applications = ApplicationService::new(ApplicationPorts {
            units_of_work: Arc::new(InMemoryUnitOfWorkFactory::default()),
            applications: Arc::new(stores.applications),
            clients: Arc::new(stores.clients),
            resource_servers: Arc::new(stores.resource_servers),
            digest: Arc::new(FakeDigest),
            random: Arc::new(DistinctRandom),
            clock: Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH)),
        });
        let app = applications
            .create_application(
                &tenant,
                ApplicationSettings {
                    name: "Desktop".into(),
                    first_party: false,
                },
                Caller::system(),
            )
            .await
            .expect("application");
        let mut settings = ClientSettings::new(
            "Desktop",
            ClientType::Public,
            vec![GrantType::AuthorizationCode],
            vec![REDIRECT.into()],
        );
        settings.allowed_scopes = vec!["mcp:identity".to_owned()];
        let (client, _) = applications
            .create_client(
                &tenant,
                CreateClient {
                    application_id: app.id(),
                    client_type: ClientType::Public,
                    settings,
                    secret_lifetime: None,
                },
                Caller::system(),
            )
            .await
            .expect("client");
        let bindings =
            json!([{"tenant_id":tenant.tenant_id(),"client_id":client.id(),"document_url":URL}]);
        let http = Arc::new(Server::default());
        let docs = Some(Extension(
            ClientDocuments::new(&bindings.to_string(), applications, http.clone()).expect("valid"),
        ));
        let prefix = format!("client_id={URL}&redirect_uri={REDIRECT}&resource={ISSUER}/mcp");
        let query = format!(
            "{prefix}&response_type=code&scope=mcp:identity&code_challenge_method=S256&code_challenge=value"
        );
        let other = TenantContext::assume(TenantId::generate());
        for invalid in [
            format!("{query}&client_id={URL}"),
            query.replace("S256", "plain"),
            query.replace("/mcp", "/other"),
            query.replace(URL, "https://other.example/doc"),
        ] {
            assert!(
                resolve(docs.clone(), &tenant, ISSUER, invalid.as_bytes(), false)
                    .await
                    .is_none()
            );
        }
        assert!(
            resolve(docs.clone(), &other, ISSUER, query.as_bytes(), false)
                .await
                .is_none()
        );
        assert_eq!(http.0.load(Ordering::Relaxed), 0);
        let token = format!("{prefix}&grant_type=authorization_code&code=abc&code_verifier=xyz");
        for (body, exchange) in [(query, false), (token, true)] {
            let params = resolve(docs.clone(), &tenant, ISSUER, body.as_bytes(), exchange)
                .await
                .expect("approved");
            assert_eq!(
                one(&params, "client_id"),
                Some(client.id().to_string().as_str())
            );
        }
        assert_eq!(http.0.load(Ordering::Relaxed), 2);
    }
}
