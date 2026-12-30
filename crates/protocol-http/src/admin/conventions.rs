//! The conventions of the administration interface, for every operation at
//! once: the tag of a resource in `ETag`, `If-None-Match` on its read,
//! `If-Match` on its changes under a lock of the resource, and
//! `Idempotency-Key` on every `POST`.
//!
//! One layer wraps every route of the administration and console
//! interfaces. It works from [`ADMIN_OPERATIONS`] and
//! [`ADMIN_CONDITIONAL_CHANGES`]: a handler does nothing for it. Specified
//! in `docs/api/admin-conventions.md`; the reasons are Decision 0109.

use super::{
    ADMIN_CONDITIONAL_CHANGES, ADMIN_OPERATIONS, IfMatch, Shared, authorize, failed, problem,
    support_grants,
};
use crate::address::RequestAddress;
use crate::tenant::TenantSlug;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hodor_kernel::{Actor, Caller, TenantContext, UserId};
use hodor_tenant::api::{Claim, ClaimId, IdempotencyKey, InterfaceGuards, KeptAnswer, Lock, names};
use std::time::Duration;
use tower::ServiceExt as _;

/// The header of a key.
const IDEMPOTENCY_KEY: HeaderName = HeaderName::from_static("idempotency-key");

/// The header that marks a kept answer.
const IDEMPOTENT_REPLAYED: HeaderName = HeaderName::from_static("idempotent-replayed");

/// The largest body a guarded request or answer is read into memory with:
/// the same as every body of the interface.
const LARGEST_BODY: usize = 4 * 1024 * 1024;

/// How often, and how many times, a change tries to take a lock another
/// change holds: every 50 milliseconds for 5 seconds.
const LOCK_PAUSE: Duration = Duration::from_millis(50);
const LOCK_TRIES: u32 = 100;

tokio::task_local! {
    /// The caller the layer authorized, for the handler of the request
    /// and for the reads the layer makes of the resource it changes.
    static AUTHORIZED: Authorized;
}

/// What the layer authorized: an operation, and the read of the resource
/// it changes.
#[derive(Clone)]
struct Authorized {
    caller: Caller,
    method: &'static str,
    path: &'static str,
    read: Option<&'static str>,
}

/// The caller the layer already authorized for this operation, if it did:
/// [`authorize`] answers it at once instead of checking again.
pub(super) fn authorized(method: &str, path: &str) -> Option<Caller> {
    AUTHORIZED
        .try_with(|authorized| {
            let same = authorized.method == method && authorized.path == path;
            let its_read = method == "GET" && authorized.read == Some(path);
            (same || its_read).then_some(authorized.caller)
        })
        .ok()
        .flatten()
}

/// The state of the layer: the handlers' state, and the routes without the
/// layer, through which it reads a resource.
#[derive(Clone)]
pub(super) struct Guarded {
    pub(super) shared: Shared,
    pub(super) reader: Router,
}

/// An operation found: its method, its path as the table writes it, and
/// the value of each parameter of its path.
type Found = (&'static str, &'static str, Vec<(&'static str, String)>);

/// The operation of a request: its method and path as [`ADMIN_OPERATIONS`]
/// writes them, with the value of each parameter of the path. Of two that
/// fit, the one with more fixed characters is chosen, so that
/// `/groups/{group_id}/members:remove` wins over `/groups/{group_id}/members`
/// would it ever fit both.
pub(super) fn operation(method: &str, path: &str) -> Option<Found> {
    ADMIN_OPERATIONS
        .iter()
        .filter(|(m, _, _)| *m == method)
        .filter_map(|(m, template, _)| fits(template, path).map(|values| (*m, *template, values)))
        .max_by_key(|(_, template, _)| fixed_characters(template))
}

fn fixed_characters(template: &str) -> usize {
    let mut inside = false;
    template
        .chars()
        .filter(|character| {
            match character {
                '{' => inside = true,
                '}' => {
                    inside = false;
                    return false;
                }
                _ => {}
            }
            !inside
        })
        .count()
}

/// The values of the parameters of `template` in `path`, if it fits. A
/// segment `{name}` takes a whole segment; `{name}:action` takes a segment
/// that ends with `:action`, without it.
fn fits(template: &'static str, path: &str) -> Option<Vec<(&'static str, String)>> {
    let mut segments = path.split('/');
    let mut values = Vec::new();
    for expected in template.split('/') {
        let segment = segments.next()?;
        match expected
            .strip_prefix('{')
            .and_then(|rest| rest.split_once('}'))
        {
            Some((name, suffix)) => {
                let value = segment.strip_suffix(suffix)?;
                if value.is_empty() {
                    return None;
                }
                values.push((name, value.to_owned()));
            }
            None if expected == segment => {}
            None => return None,
        }
    }
    segments.next().is_none().then_some(values)
}

/// `template` with its parameters replaced by their values.
fn filled(template: &str, values: &[(&str, String)]) -> String {
    values
        .iter()
        .fold(template.to_owned(), |path, (name, value)| {
            path.replace(&format!("{{{name}}}"), value)
        })
}

/// The read of the resource a change changes, and whether the change
/// requires `If-Match`.
fn conditional(method: &str, template: &str) -> Option<(&'static str, IfMatch)> {
    ADMIN_CONDITIONAL_CHANGES
        .iter()
        .find(|(m, change, _, _)| *m == method && *change == template)
        .map(|(_, _, read, if_match)| (*read, *if_match))
}

/// Whether `template` is the read of a resource that changes.
fn tagged_read(template: &str) -> bool {
    ADMIN_CONDITIONAL_CHANGES
        .iter()
        .any(|(_, _, read, _)| *read == template)
}

fn header<'h>(headers: &'h HeaderMap, name: &HeaderName) -> Option<&'h str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// The layer itself.
pub(super) async fn guard(
    State(guarded): State<Guarded>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let (Some((method, template, values)), Some(tenant)) = (
        operation(&method, &path),
        request.extensions().get::<TenantContext>().cloned(),
    ) else {
        return next.run(request).await;
    };
    // A platform administrator reading through a support grant, at the
    // administration interface only: the console recognizes only the
    // tenant's own sessions.
    if guarded.shared.by_session.is_none()
        && request
            .headers()
            .contains_key(&support_grants::SUPPORT_GRANT)
    {
        let caller = match support_grants::through_grant(
            &guarded.shared,
            &tenant,
            request.headers(),
            method,
            template,
            &path,
        )
        .await
        {
            Ok(caller) => caller,
            Err(refused) => return *refused,
        };
        let authorized = Authorized {
            caller,
            method,
            path: template,
            read: None,
        };
        let guards = &guarded.shared.guards;
        let answer = async {
            if tagged_read(template) {
                read_with_tag(guards, request, next).await
            } else {
                next.run(request).await
            }
        };
        return AUTHORIZED.scope(authorized, answer).await;
    }
    if method == "GET" {
        return if tagged_read(template) {
            read_with_tag(&guarded.shared.guards, request, next).await
        } else {
            next.run(request).await
        };
    }
    let change = conditional(method, template);
    let keyed = method == "POST" && request.headers().contains_key(IDEMPOTENCY_KEY);
    if change.is_none() && !keyed {
        return next.run(request).await;
    }
    // Who asks, and whether they may, before anything else.
    let caller = match authorize(
        &guarded.shared,
        &tenant,
        request.headers(),
        method,
        template,
    )
    .await
    {
        Ok(caller) => caller,
        Err(refused) => return *refused,
    };
    let authorized = Authorized {
        caller,
        method,
        path: template,
        read: change.map(|(read, _)| read),
    };
    let work = Work {
        guarded: &guarded,
        tenant: &tenant,
        slug: request.extensions().get::<TenantSlug>().cloned(),
        address: request.extensions().get::<RequestAddress>().cloned(),
        caller: &caller,
        path: &path,
        resource: change.map(|(read, if_match)| (filled(read, &values), if_match)),
    };
    AUTHORIZED
        .scope(authorized, work.run(request, next, keyed))
        .await
}

/// A guarded request on its way.
struct Work<'a> {
    guarded: &'a Guarded,
    tenant: &'a TenantContext,
    /// The tenant's slug, for the reads of the resource.
    slug: Option<TenantSlug>,
    /// The address the request reached, for the same reads.
    address: Option<RequestAddress>,
    caller: &'a Caller,
    path: &'a str,
    /// The resource the request changes, by the path of its read.
    resource: Option<(String, IfMatch)>,
}

impl Work<'_> {
    async fn run(self, request: Request, next: Next, keyed: bool) -> Response {
        if !keyed {
            return self.conditionally(request, next).await;
        }
        let guards = &self.guarded.shared.guards;
        let user = match self.caller.actor {
            Actor::User(user) => user,
            _ => return self.conditionally(request, next).await,
        };
        let (claim, request) = match self.claim(guards, user, request).await {
            Ok(claimed) => claimed,
            Err(answer) => return *answer,
        };
        let response = self.conditionally(request, next).await;
        if !response.status().is_success() {
            // Nothing was made: the key is free for the request again.
            if let Err(error) = guards.give_back(self.tenant, claim).await {
                tracing::warn!(code = error.code(), "an idempotency key was not given back");
            }
            return response;
        }
        let (parts, body) = response.into_parts();
        let Ok(bytes) = axum::body::to_bytes(body, LARGEST_BODY).await else {
            let _ = guards.give_back(self.tenant, claim).await;
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "request.answer_unreadable",
                "the answer could not be read",
            )
            .into_response();
        };
        let kept = KeptAnswer {
            status: parts.status.as_u16(),
            location: header(&parts.headers, &header::LOCATION).map(str::to_owned),
            body: bytes.to_vec(),
        };
        if let Err(error) = guards.keep(self.tenant, claim, &kept).await {
            // The answer goes out all the same: what was made is made. A
            // repeat finds the key claimed, then free after its minute.
            tracing::warn!(code = error.code(), "an answer was not kept with its key");
        }
        Response::from_parts(parts, Body::from(bytes))
    }

    /// Claims the request's key. Answers the request back, with its body
    /// read, when the key is this request's; otherwise what to answer.
    async fn claim(
        &self,
        guards: &InterfaceGuards,
        user: UserId,
        request: Request,
    ) -> Result<(ClaimId, Request), Box<Response>> {
        let key = header(request.headers(), &IDEMPOTENCY_KEY)
            .ok_or(())
            .and_then(|value| IdempotencyKey::parse(value).map_err(|_| ()))
            .map_err(|()| {
                problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "request.idempotency_key_invalid",
                    "Idempotency-Key must be 1 to 255 visible ASCII characters",
                )
            })?;
        let (parts, body) = request.into_parts();
        let bytes: Bytes = axum::body::to_bytes(body, LARGEST_BODY)
            .await
            .map_err(|_| {
                problem(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request.body_too_large",
                    "the body is too large",
                )
            })?;
        let fingerprint = guards.fingerprint(parts.method.as_str(), self.path, &bytes);
        let claim = guards
            .claim(self.tenant, user, &key, fingerprint)
            .await
            .map_err(failed)?;
        match claim {
            Claim::Claimed(claim) => Ok((claim, Request::from_parts(parts, Body::from(bytes)))),
            Claim::Answered(kept) => Err(Box::new(replayed(kept))),
            Claim::InProgress => Err(problem(
                StatusCode::CONFLICT,
                "request.idempotency_key_in_progress",
                "a request with this Idempotency-Key is still being answered",
            )),
            Claim::AnswerNotKept => Err(problem(
                StatusCode::CONFLICT,
                "request.idempotency_answer_not_kept",
                "a request with this Idempotency-Key was answered, and its answer was not kept",
            )),
            Claim::Reused => Err(problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "request.idempotency_key_reused",
                "this Idempotency-Key was used for another request",
            )),
        }
    }

    /// Runs the request, under the lock of the resource it changes and
    /// against `If-Match` when it changes one.
    async fn conditionally(&self, request: Request, next: Next) -> Response {
        let Some((resource, if_match)) = &self.resource else {
            return next.run(request).await;
        };
        let precondition = header(request.headers(), &header::IF_MATCH).map(str::to_owned);
        if precondition.is_none() && *if_match == IfMatch::Required {
            return problem(
                StatusCode::PRECONDITION_REQUIRED,
                "request.precondition_required",
                "this change requires If-Match with the ETag of the resource as it was read",
            )
            .into_response();
        }
        let guards = &self.guarded.shared.guards;
        let lock = match self.lock(guards, resource).await {
            Ok(lock) => lock,
            Err(answer) => return *answer,
        };
        let response = match self.checked(precondition.as_deref(), resource).await {
            Some(refused) => refused,
            None => {
                let removes = request.method() == Method::DELETE;
                let mut response = next.run(request).await;
                if response.status().is_success()
                    && !removes
                    && let Some(tag) = self.tag_of(resource).await
                {
                    response.headers_mut().insert(header::ETAG, tag);
                }
                response
            }
        };
        if let Err(error) = guards.unlock(self.tenant, lock).await {
            tracing::warn!(
                code = error.code(),
                "a lock of a resource was not given back"
            );
        }
        response
    }

    /// Takes the lock of the resource, waiting for another change of it to
    /// finish.
    async fn lock(&self, guards: &InterfaceGuards, resource: &str) -> Result<Lock, Box<Response>> {
        for _ in 0..LOCK_TRIES {
            if let Some(lock) = guards.lock(self.tenant, resource).await.map_err(failed)? {
                return Ok(lock);
            }
            tokio::time::sleep(LOCK_PAUSE).await;
        }
        Err(problem(
            StatusCode::CONFLICT,
            "request.change_in_progress",
            "another change of this resource did not finish; read it again and retry",
        ))
    }

    /// `412` when the resource is no longer at a version `If-Match` names.
    /// A resource that cannot be read, because it does not exist, is left
    /// to the operation to answer.
    async fn checked(&self, precondition: Option<&str>, resource: &str) -> Option<Response> {
        let precondition = precondition?;
        let tag = self.tag_of(resource).await?;
        if names(precondition, tag.to_str().unwrap_or_default()) {
            return None;
        }
        let mut refused = problem(
            StatusCode::PRECONDITION_FAILED,
            "request.precondition_failed",
            "the resource changed since the version If-Match names; read it again",
        );
        refused.headers_mut().insert(header::ETAG, tag);
        Some(*refused)
    }

    /// The tag of the resource as it is now, read through the routes, or
    /// nothing when it cannot be read.
    async fn tag_of(&self, resource: &str) -> Option<HeaderValue> {
        let mut read = Request::builder()
            .method(Method::GET)
            .uri(resource)
            .body(Body::empty())
            .ok()?;
        read.extensions_mut().insert(self.tenant.clone());
        if let Some(slug) = &self.slug {
            read.extensions_mut().insert(slug.clone());
        }
        if let Some(address) = &self.address {
            read.extensions_mut().insert(address.clone());
        }
        let answer = self.guarded.reader.clone().oneshot(read).await.ok()?;
        if answer.status() != StatusCode::OK {
            return None;
        }
        let bytes = axum::body::to_bytes(answer.into_body(), LARGEST_BODY)
            .await
            .ok()?;
        HeaderValue::from_str(&self.guarded.shared.guards.tag(&bytes)).ok()
    }
}

/// A kept answer, answered again.
fn replayed(kept: KeptAnswer) -> Response {
    let mut response = Response::new(Body::from(kept.body));
    *response.status_mut() = StatusCode::from_u16(kept.status).unwrap_or(StatusCode::OK);
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(IDEMPOTENT_REPLAYED, HeaderValue::from_static("true"));
    if let Some(location) = kept
        .location
        .and_then(|location| HeaderValue::from_str(&location).ok())
    {
        headers.insert(header::LOCATION, location);
    }
    response
}

/// A read of a resource that changes, with its tag, and `304` when
/// `If-None-Match` names it.
async fn read_with_tag(guards: &InterfaceGuards, request: Request, next: Next) -> Response {
    let unchanged_if = header(request.headers(), &header::IF_NONE_MATCH).map(str::to_owned);
    let response = next.run(request).await;
    if response.status() != StatusCode::OK {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, LARGEST_BODY).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let tag = guards.tag(&bytes);
    let Ok(value) = HeaderValue::from_str(&tag) else {
        return Response::from_parts(parts, Body::from(bytes));
    };
    parts.headers.insert(header::ETAG, value.clone());
    if unchanged_if.is_some_and(|named| names(&named, &tag)) {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        response.headers_mut().insert(header::ETAG, value);
        return response;
    }
    Response::from_parts(parts, Body::from(bytes))
}

#[cfg(test)]
mod tests {
    use super::{filled, fits, operation};

    #[test]
    fn a_path_fits_its_operation_with_its_values() {
        let (method, template, values) = operation("POST", "/users/0193:suspend").expect("suspend");
        assert_eq!((method, template), ("POST", "/users/{user_id}:suspend"));
        assert_eq!(values, [("user_id", "0193".to_owned())]);

        let (_, template, _) = operation("POST", "/groups/7/members:remove").expect("remove");
        assert_eq!(template, "/groups/{group_id}/members:remove");
        let (_, template, _) = operation("POST", "/groups/7/members").expect("add");
        assert_eq!(template, "/groups/{group_id}/members");
        let (_, template, _) =
            operation("POST", "/certificate-authority:install").expect("install");
        assert_eq!(template, "/certificate-authority:install");
        let (_, template, values) =
            operation("PUT", "/resource-servers/1/permissions/document:read").expect("permission");
        assert_eq!(
            template,
            "/resource-servers/{resource_server_id}/permissions/{permission}"
        );
        assert_eq!(values[1], ("permission", "document:read".to_owned()));

        assert!(operation("GET", "/users/1/unknown").is_none());
        assert!(operation("POST", "/users/1:unknown").is_none());
        assert!(operation("PATCH", "/users").is_none());
        assert!(fits("/users/{user_id}:suspend", "/users/:suspend").is_none());
    }

    #[test]
    fn a_read_is_filled_with_the_values_of_its_change() {
        let (_, _, values) = operation("POST", "/keys/sig/versions/9:revoke").expect("revoke");
        assert_eq!(filled("/keys/{key_set}", &values), "/keys/sig");
    }
}
