//! Tenant resolution from the URL.
//!
//! The tenant of a request comes from the host it reached, when that host
//! is a tenant's own, and otherwise from the path prefix `/tenants/{slug}`; never
//! from another header, a query parameter or a body. See
//! `docs/architecture/multi-tenancy.md` and
//! `docs/architecture/contexts/tenant.md`, "How a request finds its
//! tenant".

use crate::address::RequestAddress;
use crate::problem::Problem;
use axum::extract::{OriginalUri, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hodor_kernel::{DomainError, TenantContext};
use std::sync::Arc;

/// Whether a tenant may serve requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantStatus {
    /// Serving normally.
    Active,
    /// Data is kept but every request is refused.
    Suspended,
}

/// A tenant found for a slug.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTenant {
    /// The context handlers will run under.
    pub context: TenantContext,
    /// Whether the tenant may serve requests.
    pub status: TenantStatus,
}

/// Finds tenants by slug. Implemented by the composition root on top of the
/// tenant context.
#[async_trait::async_trait]
pub trait TenantResolver: Send + Sync {
    /// Returns the tenant with this slug, or `None` if there is none.
    ///
    /// # Errors
    ///
    /// Returns an error if the lookup itself fails.
    async fn resolve(&self, slug: &str) -> Result<Option<ResolvedTenant>, DomainError>;

    /// Returns the tenant whose own host `host` is, while the installation
    /// offers hosts and the tenant holds its domain, or `None` for a host
    /// that is the installation's. `host` is lowercased, without a port
    /// and a final dot.
    ///
    /// # Errors
    ///
    /// Returns an error if the lookup itself fails.
    async fn resolve_host(&self, host: &str) -> Result<Option<HostedTenant>, DomainError> {
        let _ = host;
        Ok(None)
    }
}

/// A tenant found for its own host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedTenant {
    /// The tenant's slug, under which the router serves its routes.
    pub slug: String,
    /// The host's origin: `https://` and its name, with the port the web
    /// server in front answers hosts at when it is not 443.
    pub origin: String,
    /// The tenant, with its status.
    pub tenant: ResolvedTenant,
}

/// A request that reached a tenant's own host, found before routing.
#[derive(Debug, Clone)]
struct ReachedHost {
    name: String,
    hosted: HostedTenant,
}

/// The slug of the tenant a request is for, as it appears in the path.
/// Handlers use it to scope cookies to the tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantSlug(pub String);

/// Same response whether the slug is malformed, unknown or absent, so that
/// tenant names cannot be probed by comparing answers.
fn not_found() -> Response {
    Problem::new(
        StatusCode::NOT_FOUND,
        "tenant.not_found",
        "the requested resource does not exist",
    )
    .into_response()
}

/// Slugs are lowercase letters, digits and hyphens, 2 to 63 characters,
/// starting with a letter or digit. Anything else cannot be a tenant and is
/// rejected without a lookup.
fn is_valid_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    (2..=63).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Extracts the slug from a path of the form `/tenants/{slug}[/...]`.
fn slug_of(path: &str) -> Option<&str> {
    let mut segments = path.split('/').skip(1);
    (segments.next()? == "tenants")
        .then(|| segments.next())
        .flatten()
}

/// The host of a request: the authority of its target in HTTP/2, or its
/// `Host` header, lowercased, without its port and one final dot. Never
/// another header. `None` for an address by number or no host at all.
fn host_of(request: &Request) -> Option<String> {
    let given = match request.uri().authority() {
        Some(authority) => authority.host().to_owned(),
        None => {
            let value = request.headers().get(header::HOST)?.to_str().ok()?;
            value
                .parse::<axum::http::uri::Authority>()
                .ok()?
                .host()
                .to_owned()
        }
    };
    let name = given
        .strip_suffix('.')
        .unwrap_or(&given)
        .to_ascii_lowercase();
    if name.is_empty() || name.starts_with('[') || name.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    Some(name)
}

/// Whether a path is one of the files of the pages or of the console, the
/// same for every tenant, which a tenant's host answers too.
fn is_shared_file(path: &str) -> bool {
    path.starts_with(crate::pages::PAGE_ASSETS_PATH)
        || path.starts_with(crate::pages::CONSOLE_ASSETS_PATH)
}

/// RFC 9728 and RFC 8414 put the well-known prefix *before* the
/// issuer path. Reuse normal tenant resolution, including suspensions.
/// A verified tenant host already has pathless issuer discovery.
async fn installation(mut request: Request, next: Next) -> Response {
    if matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    ) {
        let path = request.uri().path();
        let alias = path
            .strip_prefix("/.well-known/oauth-protected-resource/tenants/")
            .and_then(|tail| tail.strip_suffix("/mcp"))
            .map(|slug| (slug, "oauth-protected-resource/mcp"))
            .or_else(|| {
                path.strip_prefix("/.well-known/oauth-authorization-server/tenants/")
                    .map(|slug| (slug, "oauth-authorization-server"))
            });
        if let Some((slug, suffix)) = alias.filter(|(slug, _)| is_valid_slug(slug))
            && let Ok(uri) = format!("/tenants/{slug}/.well-known/{suffix}").parse::<Uri>()
        {
            *request.uri_mut() = uri.clone();
            request.extensions_mut().insert(OriginalUri(uri));
        }
    }
    next.run(request).await
}

/// Outermost middleware of routing: a request that reached a tenant's own
/// host is answered as that tenant, every address without the path prefix.
/// Its path is given to the router under `/tenants/{slug}`, where the tenant's
/// routes are, and the tenant found is kept for [`resolve_tenant`]. A path
/// that starts with `/tenants/` there is not found, whatever slug it names. Any
/// other host is the installation's, and its request goes on unchanged.
pub(crate) async fn route_by_host(
    State(resolver): State<Arc<dyn TenantResolver>>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(name) = host_of(&request) else {
        return installation(request, next).await;
    };
    let hosted = match resolver.resolve_host(&name).await {
        Ok(Some(hosted)) => hosted,
        Ok(None) => return installation(request, next).await,
        Err(error) => return Problem::from(error).into_response(),
    };
    let path = request.uri().path().to_owned();
    if path == "/tenants" || path.starts_with("/tenants/") {
        return route_not_found();
    }
    if !is_shared_file(&path) {
        let routed = match request.uri().query() {
            Some(query) => format!("/tenants/{}{path}?{query}", hosted.slug),
            None => format!("/tenants/{}{path}", hosted.slug),
        };
        let Ok(uri) = routed.parse::<Uri>() else {
            return route_not_found();
        };
        *request.uri_mut() = uri.clone();
        request.extensions_mut().insert(OriginalUri(uri));
    }
    read_host_cookies(request.headers_mut());
    request
        .extensions_mut()
        .insert(ReachedHost { name, hosted });
    next.run(request).await
}

/// On a tenant's host Hodor writes its cookies with the `__Host-` prefix,
/// which no other host can set, and reads only those: each is given to the
/// handlers under its `__Secure-` name, the one they read on the
/// installation's address, and a `__Secure-` cookie the browser sent, which
/// a neighbouring host could have set for the whole domain, is dropped.
/// Every other cookie is left as it is.
fn read_host_cookies(headers: &mut HeaderMap) {
    let sent: Vec<HeaderValue> = headers.get_all(header::COOKIE).iter().cloned().collect();
    if sent.is_empty() {
        return;
    }
    headers.remove(header::COOKIE);
    for value in sent {
        let Ok(value) = value.to_str() else {
            continue;
        };
        let kept: Vec<String> = value
            .split(';')
            .map(str::trim)
            .filter(|pair| !pair.is_empty())
            .filter_map(|pair| {
                if let Some(rest) = pair.strip_prefix(HOST_COOKIE_PREFIX) {
                    Some(format!("{SECURE_COOKIE_PREFIX}{rest}"))
                } else if pair.starts_with(SECURE_COOKIE_PREFIX) {
                    None
                } else {
                    Some(pair.to_owned())
                }
            })
            .collect();
        if kept.is_empty() {
            continue;
        }
        if let Ok(value) = HeaderValue::from_str(&kept.join("; ")) {
            headers.append(header::COOKIE, value);
        }
    }
}

/// What the name of a cookie Hodor writes on a tenant's host starts with.
const HOST_COOKIE_PREFIX: &str = "__Host-";
/// What the name of a cookie Hodor writes on the installation's address
/// starts with.
const SECURE_COOKIE_PREFIX: &str = "__Secure-";

fn route_not_found() -> Response {
    Problem::new(
        StatusCode::NOT_FOUND,
        "route.not_found",
        "the requested resource does not exist",
    )
    .into_response()
}

/// Middleware for everything under `/tenants/{slug}`: resolves the tenant and
/// makes its [`TenantContext`] available to handlers as a request
/// extension, with the [`RequestAddress`] the request reached.
pub(crate) async fn resolve_tenant(
    State(resolver): State<Arc<dyn TenantResolver>>,
    request: Request,
    next: Next,
) -> Response {
    if let Some(reached) = request.extensions().get::<ReachedHost>().cloned() {
        let address = RequestAddress::tenant_host(
            reached.hosted.slug.clone(),
            reached.name,
            reached.hosted.origin,
        );
        return admit(
            reached.hosted.tenant,
            &reached.hosted.slug,
            address,
            request,
            next,
        )
        .await;
    }
    // Inside a nested router the request URI has the prefix stripped; the
    // original one is kept in an extension.
    let path = request
        .extensions()
        .get::<OriginalUri>()
        .map_or_else(|| request.uri().path(), |original| original.0.path())
        .to_owned();
    let Some(slug) = slug_of(&path).filter(|slug| is_valid_slug(slug)) else {
        return not_found();
    };

    match resolver.resolve(slug).await {
        Ok(Some(tenant)) => {
            let address = RequestAddress::installation(slug);
            let slug = slug.to_owned();
            admit(tenant, &slug, address, request, next).await
        }
        Ok(None) => not_found(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// Answers by the tenant's status: an active tenant's request goes on with
/// its context, slug and address.
async fn admit(
    tenant: ResolvedTenant,
    slug: &str,
    address: RequestAddress,
    mut request: Request,
    next: Next,
) -> Response {
    match tenant.status {
        TenantStatus::Active => {
            tracing::Span::current().record(
                "tenant_id",
                tracing::field::display(tenant.context.tenant_id()),
            );
            request.extensions_mut().insert(TenantSlug(slug.to_owned()));
            // What a client or a browser carries records the address it was
            // made at, through the context, and is good only there.
            let context = tenant.context.at_host(address.host().map(str::to_owned));
            request.extensions_mut().insert(address);
            request.extensions_mut().insert(context);
            next.run(request).await
        }
        TenantStatus::Suspended => Problem::new(
            StatusCode::FORBIDDEN,
            "tenant.suspended",
            "this tenant is suspended",
        )
        .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn on_a_host_only_host_cookies_are_read_under_their_installation_names() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_static(
                "__Secure-hodor_session=tossed; __Host-hodor_session=own; theme=dark",
            ),
        );
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("__Secure-hodor_sign_in=tossed"),
        );
        read_host_cookies(&mut headers);
        let read: Vec<&str> = headers
            .get_all(header::COOKIE)
            .iter()
            .map(|value| value.to_str().expect("text"))
            .collect();
        assert_eq!(read, ["__Secure-hodor_session=own; theme=dark"]);
    }

    #[test]
    fn slug_follows_the_tenants_prefix() {
        assert_eq!(slug_of("/tenants/acme"), Some("acme"));
        assert_eq!(slug_of("/tenants/acme/oauth2/token"), Some("acme"));
        assert_eq!(slug_of("/x/acme"), None);
        assert_eq!(slug_of("/tenants"), None);
        assert_eq!(slug_of("/"), None);
    }

    fn request(uri: &str, host: Option<&str>) -> Request {
        let mut builder = Request::builder().uri(uri);
        if let Some(host) = host {
            builder = builder.header(header::HOST, host);
        }
        builder.body(axum::body::Body::empty()).expect("a request")
    }

    #[test]
    fn the_host_is_read_from_the_host_header_or_the_authority_alone() {
        assert_eq!(
            host_of(&request("/x", Some("Login.Example.COM"))).as_deref(),
            Some("login.example.com")
        );
        assert_eq!(
            host_of(&request("/x", Some("login.example.com:8443"))).as_deref(),
            Some("login.example.com")
        );
        assert_eq!(
            host_of(&request("/x", Some("login.example.com."))).as_deref(),
            Some("login.example.com")
        );
        // The authority of an HTTP/2 target wins over the header.
        assert_eq!(
            host_of(&request(
                "https://login.example.com/x",
                Some("other.example.com")
            ))
            .as_deref(),
            Some("login.example.com")
        );
        for numbered in ["127.0.0.1:8080", "[::1]:8080", "10.0.0.2"] {
            assert_eq!(host_of(&request("/x", Some(numbered))), None, "{numbered}");
        }
        assert_eq!(host_of(&request("/x", None)), None);
        let mut forwarded = request("/x", None);
        forwarded.headers_mut().insert(
            "x-forwarded-host",
            axum::http::HeaderValue::from_static("login.example.com"),
        );
        forwarded.headers_mut().insert(
            "forwarded",
            axum::http::HeaderValue::from_static("host=login.example.com"),
        );
        assert_eq!(host_of(&forwarded), None, "never a forwarded header");
    }

    #[test]
    fn slugs_are_validated_strictly() {
        for valid in ["ac", "acme", "acme-corp", "a1", "1a", &"a".repeat(63)] {
            assert!(is_valid_slug(valid), "{valid}");
        }
        for invalid in [
            "",
            "a",
            "-acme",
            "Acme",
            "ac me",
            "acme_corp",
            "acme.corp",
            "acmé",
            "..",
            &"a".repeat(64),
        ] {
            assert!(!is_valid_slug(invalid), "{invalid}");
        }
    }
}
