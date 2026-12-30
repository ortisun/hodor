//! The configuration file: where Hodor is, whether bearer tokens are read,
//! and one entry per protected application with its route rules.
//!
//! Specified in `docs/operations/hodor-ext-authz.md`, "Configuration".

use crate::pattern::PathPattern;
use serde::Deserialize;
use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

/// Where Envoy's JWT filter writes the claims it checked, unless the
/// configuration names another namespace.
pub const JWT_FILTER_NAMESPACE: &str = "envoy.filters.http.jwt_authn";
/// How long one call to Hodor may take, unless the configuration says.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(1000);
/// The longest a call to Hodor may be allowed to take.
const MAX_TIMEOUT_MILLISECONDS: u64 = 60_000;

/// Why the configuration cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the configuration cannot be used: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

fn refused(reason: impl Into<String>) -> ConfigError {
    ConfigError(reason.into())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    hodor: HodorFile,
    #[serde(default)]
    token: Option<TokenFile>,
    #[serde(default)]
    applications: Vec<ApplicationFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HodorFile {
    url: String,
    tenant: String,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    timeout_milliseconds: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
enum TokenFile {
    Bearer,
    Metadata(MetadataFile),
    Header(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MetadataFile {
    #[serde(default)]
    namespace: Option<String>,
    key: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationFile {
    destination: String,
    client_id: Option<String>,
    api_key_file: Option<String>,
    svid_file: Option<String>,
    #[serde(default)]
    require_token: bool,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default)]
    routes: Vec<RouteFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteFile {
    methods: Vec<String>,
    path: String,
    resource_type: String,
    action: String,
}

/// How bearer tokens are read. In every form, the token is the bearer
/// token in `Authorization`, whose signature the adapter checks itself
/// against the tenant's key set (Decision 0082); the two forms written
/// before add one rule each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenSource {
    /// `"bearer"`: the bearer token alone.
    Bearer,
    /// Written before: the claims the proxy wrote in the request's
    /// metadata, `filter_metadata[namespace][key]`, are no longer read,
    /// but deny a request that carries them without a bearer token.
    Metadata {
        /// The filter's namespace.
        namespace: String,
        /// The key, the value of `payload_in_metadata`.
        key: String,
    },
    /// Written before: a header of the claims, base64url-encoded, no
    /// longer read for them, which denies a request unless it is exactly
    /// the bearer token's claims part.
    Header(String),
}

/// One route rule: these methods and this path give this resource type and
/// action.
#[derive(Debug, Clone)]
pub struct Route {
    /// The methods, in capitals.
    pub methods: Vec<String>,
    /// The path pattern.
    pub path: PathPattern,
    /// The resource type asked about.
    pub resource_type: String,
    /// The action asked about.
    pub action: String,
}

/// How the adapter proves its identity to the Authorization API.
#[derive(Debug, Clone)]
pub enum Credential {
    /// Client credentials with a forwarded SPIFFE certificate or a JWT-SVID.
    Mesh(String, Option<String>),
    /// A sensitive Authorization header loaded from a mounted Secret.
    ApiKey(reqwest::header::HeaderValue),
}

impl Credential {
    fn read(application: &ApplicationFile, url: &str) -> Result<Self, ConfigError> {
        if let Some(path) = &application.svid_file
            && (path.is_empty()
                || application.client_id.is_none()
                || application.api_key_file.is_some())
        {
            return Err(refused("svid_file requires a path and a client_id"));
        }
        match (&application.client_id, &application.api_key_file) {
            (Some(client), None) if !client.is_empty() => {
                Ok(Self::Mesh(client.clone(), application.svid_file.clone()))
            }
            (None, Some(path)) if !path.is_empty() => {
                if !url.starts_with("https://") {
                    return Err(refused("api_key_file requires an HTTPS hodor.url"));
                }
                let text = std::fs::read_to_string(path)
                    .map_err(|_| refused("cannot read api_key_file"))?;
                let key = text.trim_end_matches(['\r', '\n']);
                if !key.strip_prefix("hodor_ak_").is_some_and(|suffix| {
                    suffix.len() == 64 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
                }) {
                    return Err(refused("invalid Hodor API key file"));
                }
                let mut header = reqwest::header::HeaderValue::from_str(&format!("Bearer {key}"))
                    .map_err(|_| refused("invalid Hodor API key file"))?;
                header.set_sensitive(true);
                Ok(Self::ApiKey(header))
            }
            _ => Err(refused("supply exactly one of client_id and api_key_file")),
        }
    }
}

/// One protected application.
#[derive(Debug, Clone)]
pub struct Application {
    /// The workload's identity, as Envoy gives it in
    /// `destination.principal`.
    pub destination: String,
    /// A credential scoped to this application.
    pub credential: Credential,
    /// A caller's mesh identity alone is insufficient.
    pub require_token: bool,
    /// The audience of the application's resource server, which the
    /// checked token's `aud` must hold.
    pub audience: String,
    /// The route rules, in order.
    pub routes: Vec<Route>,
}

/// The configuration, checked.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Hodor's address, without a path and without a final `/`.
    pub hodor_url: String,
    /// The tenant's slug.
    pub tenant: String,
    /// The tenant's issuer, which `iss` must be exactly.
    pub issuer: String,
    /// How long one call to Hodor may take.
    pub timeout: Duration,
    /// How bearer tokens are read, if they are.
    pub token: Option<TokenSource>,
    /// The protected applications.
    pub applications: Vec<Application>,
}

impl Settings {
    /// Reads and checks a configuration file's text.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] saying what is wrong.
    pub fn from_json(text: &str) -> Result<Self, ConfigError> {
        let file: FileConfig =
            serde_json::from_str(text).map_err(|error| refused(error.to_string()))?;
        let hodor_url = hodor_url(&file.hodor.url)?;
        let tenant = file.hodor.tenant;
        if tenant.is_empty()
            || !tenant
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(refused(
                "hodor.tenant is a tenant's slug: lowercase letters, digits and `-`",
            ));
        }
        let issuer = match file.hodor.issuer {
            Some(issuer) if issuer.is_empty() => {
                return Err(refused("hodor.issuer, when given, is not empty"));
            }
            Some(issuer) => issuer,
            None => format!("{hodor_url}/tenants/{tenant}"),
        };
        let timeout = match file.hodor.timeout_milliseconds {
            None => DEFAULT_TIMEOUT,
            Some(milliseconds) if (1..=MAX_TIMEOUT_MILLISECONDS).contains(&milliseconds) => {
                Duration::from_millis(milliseconds)
            }
            Some(_) => {
                return Err(refused("hodor.timeout_milliseconds is from 1 to 60000"));
            }
        };
        let token = file.token.map(token_source).transpose()?;
        let mut destinations = HashSet::new();
        let mut applications = Vec::with_capacity(file.applications.len());
        for (index, application) in file.applications.into_iter().enumerate() {
            if application.destination.is_empty() {
                return Err(refused(format!(
                    "applications[{index}].destination is not empty"
                )));
            }
            if !destinations.insert(application.destination.clone()) {
                return Err(refused(format!(
                    "applications[{index}].destination `{}` is named twice",
                    application.destination
                )));
            }
            let credential = Credential::read(&application, &hodor_url)?;
            if application.require_token && token.is_none() {
                return Err(refused("require_token needs a token source"));
            }
            let audience = match application.audience {
                Some(audience) if !audience.is_empty() => audience,
                _ => {
                    return Err(refused(format!(
                        "applications[{index}].audience is the audience of the application's resource server, required and not empty"
                    )));
                }
            };
            let routes = application
                .routes
                .into_iter()
                .enumerate()
                .map(|(position, route)| {
                    self::route(route).map_err(|reason| {
                        refused(format!(
                            "applications[{index}].routes[{position}]: {reason}"
                        ))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            applications.push(Application {
                destination: application.destination,
                credential,
                require_token: application.require_token,
                audience,
                routes,
            });
        }
        Ok(Self {
            hodor_url,
            tenant,
            issuer,
            timeout,
            token,
            applications,
        })
    }

    /// The token endpoint of the tenant.
    #[must_use]
    pub fn token_endpoint(&self) -> String {
        format!("{}/tenants/{}/oauth2/token", self.hodor_url, self.tenant)
    }

    /// The tenant's published key set, at Hodor's own address: the set
    /// discovery names as `jwks_uri`, `<issuer>/oauth2/jwks`.
    #[must_use]
    pub fn key_set_endpoint(&self) -> String {
        format!("{}/tenants/{}/oauth2/jwks", self.hodor_url, self.tenant)
    }

    /// The Authorization API's `evaluate` of the tenant.
    #[must_use]
    pub fn evaluate_endpoint(&self) -> String {
        format!(
            "{}/tenants/{}/api/v1/authorization/evaluate",
            self.hodor_url, self.tenant
        )
    }
}

/// Hodor's address: `http` or `https`, a host, no path, query or fragment.
fn hodor_url(text: &str) -> Result<String, ConfigError> {
    let shape = || {
        refused(
            "hodor.url is Hodor's address, http or https, with no path, such as http://hodor:8080",
        )
    };
    let url = reqwest::Url::parse(text).map_err(|_| shape())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(shape());
    }
    Ok(text.trim_end_matches('/').to_owned())
}

fn token_source(file: TokenFile) -> Result<TokenSource, ConfigError> {
    match file {
        TokenFile::Bearer => Ok(TokenSource::Bearer),
        TokenFile::Metadata(metadata) => {
            let namespace = metadata
                .namespace
                .unwrap_or_else(|| JWT_FILTER_NAMESPACE.to_owned());
            if namespace.is_empty() || metadata.key.is_empty() {
                return Err(refused(
                    "token.metadata names a namespace, if given, and a key, neither empty",
                ));
            }
            Ok(TokenSource::Metadata {
                namespace,
                key: metadata.key,
            })
        }
        TokenFile::Header(name) => {
            let name = name.to_ascii_lowercase();
            let fits = !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
            if !fits || name == "authorization" {
                return Err(refused(
                    "token.header is the name of a header other than authorization",
                ));
            }
            Ok(TokenSource::Header(name))
        }
    }
}

fn route(file: RouteFile) -> Result<Route, String> {
    if file.methods.is_empty()
        || !file.methods.iter().all(|method| {
            !method.is_empty() && method.bytes().all(|byte| byte.is_ascii_uppercase())
        })
    {
        return Err("methods are one or more methods in capitals, such as GET".to_owned());
    }
    let path = PathPattern::parse(&file.path)?;
    if file.resource_type.is_empty() || file.action.is_empty() {
        return Err("resource_type and action are not empty".to_owned());
    }
    Ok(Route {
        methods: file.methods,
        path,
        resource_type: file.resource_type,
        action: file.action,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALLEST: &str = r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" } }"#;

    fn refusal(text: &str) -> String {
        Settings::from_json(text).expect_err("refused").0
    }

    #[test]
    fn the_smallest_file_takes_the_defaults() {
        let settings = Settings::from_json(SMALLEST).expect("read");
        assert_eq!(settings.hodor_url, "http://hodor:8080");
        assert_eq!(settings.issuer, "http://hodor:8080/tenants/acme");
        assert_eq!(settings.timeout, DEFAULT_TIMEOUT);
        assert_eq!(settings.token, None);
        assert!(settings.applications.is_empty());
        assert_eq!(
            settings.token_endpoint(),
            "http://hodor:8080/tenants/acme/oauth2/token"
        );
        assert_eq!(
            settings.evaluate_endpoint(),
            "http://hodor:8080/tenants/acme/api/v1/authorization/evaluate"
        );
        assert_eq!(
            settings.key_set_endpoint(),
            "http://hodor:8080/tenants/acme/oauth2/jwks"
        );
    }

    #[test]
    fn credentials_are_exclusive_and_api_keys_require_tls() {
        for (fields, reason) in [
            (r#""client_id":"c","api_key_file":"/key""#, "exactly one"),
            (r#""api_key_file":"/key""#, "HTTPS"),
            (r#""client_id":"c","require_token":true"#, "token source"),
        ] {
            let file = format!(
                r#"{{
                "hodor": {{"url":"http://hodor","tenant":"acme"}},
                "applications":[{{"destination":"orders","audience":"orders",{fields}}}]
            }}"#
            );
            assert!(refusal(&file).contains(reason));
        }
    }

    #[test]
    fn a_whole_file_is_read() {
        let settings = Settings::from_json(
            r#"{
              "hodor": { "url": "https://hodor.example/", "tenant": "acme",
                         "issuer": "https://login.example.com/tenants/acme", "timeout_milliseconds": 250 },
              "token": { "metadata": { "key": "hodor" } },
              "applications": [
                { "destination": "spiffe://cluster.local/ns/shop/sa/orders", "client_id": "c1",
                  "audience": "https://orders.example.com",
                  "routes": [ { "methods": ["GET", "HEAD"], "path": "/orders/{id}",
                                "resource_type": "order", "action": "read" } ] },
                { "destination": "spiffe://cluster.local/ns/shop/sa/invoices", "client_id": "c2",
                  "audience": "https://invoices.example.com" }
              ]
            }"#,
        )
        .expect("read");
        assert_eq!(settings.hodor_url, "https://hodor.example");
        assert_eq!(settings.issuer, "https://login.example.com/tenants/acme");
        assert_eq!(settings.timeout, Duration::from_millis(250));
        assert_eq!(
            settings.token,
            Some(TokenSource::Metadata {
                namespace: JWT_FILTER_NAMESPACE.to_owned(),
                key: "hodor".to_owned()
            })
        );
        assert_eq!(settings.applications.len(), 2);
        assert_eq!(
            settings.applications[0].audience,
            "https://orders.example.com"
        );
        assert_eq!(settings.applications[0].routes[0].methods, ["GET", "HEAD"]);
        assert!(settings.applications[1].routes.is_empty());
        let header = Settings::from_json(
            r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" },
                 "token": { "header": "X-Hodor-Token-Claims" } }"#,
        )
        .expect("read");
        assert_eq!(
            header.token,
            Some(TokenSource::Header("x-hodor-token-claims".to_owned()))
        );
        let bearer = Settings::from_json(
            r#"{ "hodor": { "url": "https://hodor.example", "tenant": "acme",
                            "issuer": "https://login.example.com/tenants/acme" },
                 "token": "bearer" }"#,
        )
        .expect("read");
        assert_eq!(bearer.token, Some(TokenSource::Bearer));
        // The set is read at Hodor's own address, whatever the issuer.
        assert_eq!(
            bearer.key_set_endpoint(),
            "https://hodor.example/tenants/acme/oauth2/jwks"
        );
    }

    #[test]
    fn a_file_that_breaks_a_rule_is_refused_with_its_reason() {
        for (text, says) in [
            ("{", "EOF"),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" }, "extra": 1 }"#,
                "unknown field",
            ),
            (
                r#"{ "hodor": { "url": "ftp://hodor", "tenant": "acme" } }"#,
                "hodor.url",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080/path", "tenant": "acme" } }"#,
                "hodor.url",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080?a=b", "tenant": "acme" } }"#,
                "hodor.url",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "Acme" } }"#,
                "hodor.tenant",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme", "issuer": "" } }"#,
                "hodor.issuer",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme", "timeout_milliseconds": 0 } }"#,
                "timeout",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme", "timeout_milliseconds": 60001 } }"#,
                "timeout",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" }, "token": { "metadata": { "key": "" } } }"#,
                "token.metadata",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" }, "token": { "header": "authorization" } }"#,
                "token.header",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" }, "token": "claims" }"#,
                "unknown variant",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" }, "token": { "header": "a b" } }"#,
                "token.header",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" },
                  "applications": [ { "destination": "", "client_id": "c" } ] }"#,
                "destination",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" },
                  "applications": [ { "destination": "d", "client_id": "c", "audience": "a" }, { "destination": "d", "client_id": "e", "audience": "a" } ] }"#,
                "named twice",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" },
                  "applications": [ { "destination": "d", "client_id": "" } ] }"#,
                "client_id",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" },
                  "applications": [ { "destination": "d", "client_id": "c" } ] }"#,
                "applications[0].audience",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" },
                  "applications": [ { "destination": "d", "client_id": "c", "audience": "" } ] }"#,
                "applications[0].audience",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" },
                  "applications": [ { "destination": "d", "client_id": "c", "audience": "a", "routes": [
                    { "methods": [], "path": "/", "resource_type": "t", "action": "a" } ] } ] }"#,
                "routes[0]: methods",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" },
                  "applications": [ { "destination": "d", "client_id": "c", "audience": "a", "routes": [
                    { "methods": ["get"], "path": "/", "resource_type": "t", "action": "a" } ] } ] }"#,
                "methods",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" },
                  "applications": [ { "destination": "d", "client_id": "c", "audience": "a", "routes": [
                    { "methods": ["GET"], "path": "orders", "resource_type": "t", "action": "a" } ] } ] }"#,
                "path",
            ),
            (
                r#"{ "hodor": { "url": "http://hodor:8080", "tenant": "acme" },
                  "applications": [ { "destination": "d", "client_id": "c", "audience": "a", "routes": [
                    { "methods": ["GET"], "path": "/", "resource_type": "", "action": "a" } ] } ] }"#,
                "resource_type",
            ),
        ] {
            let reason = refusal(text);
            assert!(reason.contains(says), "{text}: {reason}");
        }
    }
}
