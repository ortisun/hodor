//! The route of a sign-in: which providers the sign-in page offers and
//! whether Hodor's own ways are allowed, as the tenant's routing rules
//! decide. Asking changes nothing.
//!
//! See `docs/api/interaction-api.md`, "The route of a sign-in", and
//! `docs/architecture/contexts/federation.md`, "Routing and home realm
//! discovery".

use super::{InteractionState, OfferedBody, cookie, csrf_is_valid, handle, no_sign_in, problem};
use crate::authorize::AUTHORIZATION_COOKIE;
use crate::problem::Problem;
use crate::request::ClientAddress;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use hodor_federation::api::{Given, Route, RouteQuestion};
use hodor_kernel::{DomainError, TenantContext};
use hodor_oauth::api::PendingAuthorizationId;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use uuid::Uuid;

/// The longest `address` or `domain` a page may ask the route of.
const LONGEST_GIVEN: usize = 255;

#[derive(Debug, Serialize)]
struct RouteBody {
    routed: bool,
    providers: Vec<OfferedBody>,
    own_ways: bool,
    by_address: bool,
}

impl From<Route> for RouteBody {
    fn from(route: Route) -> Self {
        Self {
            routed: route.routed,
            providers: route
                .providers
                .into_iter()
                .map(|provider| OfferedBody {
                    alias: provider.alias,
                    display_name: provider.display_name,
                    kind: provider.kind.as_str(),
                })
                .collect(),
            own_ways: route.own_ways,
            by_address: route.by_address,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AskedBody {
    address: Option<String>,
    domain: Option<String>,
}

/// The application of the pending authorization request this browser
/// holds, read without taking it. `None` without one, or when this
/// installation keeps none.
pub(super) async fn pending_application(
    state: &InteractionState,
    tenant: &TenantContext,
    headers: &HeaderMap,
) -> Result<Option<Uuid>, DomainError> {
    let Some(authorizations) = &state.authorizations else {
        return Ok(None);
    };
    let Some((id, secret)) = cookie(headers, AUTHORIZATION_COOKIE)
        .and_then(|value| value.split_once('.'))
        .and_then(|(id, secret)| Some((id.parse::<PendingAuthorizationId>().ok()?, secret)))
    else {
        return Ok(None);
    };
    Ok(authorizations
        .pending_application(tenant, id, secret)
        .await?
        .map(|application| application.as_uuid()))
}

/// The route of `question`; without routing rules in this installation,
/// every enabled provider and Hodor's own ways, as without a rule.
async fn route_of(
    state: &InteractionState,
    tenant: &TenantContext,
    question: RouteQuestion<'_>,
) -> Result<Route, DomainError> {
    if let Some(routing) = &state.routing {
        return routing.route(tenant, question).await;
    }
    let providers = match &state.external {
        Some(external) => external.offered(tenant).await?,
        None => Vec::new(),
    };
    Ok(Route {
        routed: false,
        providers,
        own_ways: true,
        by_address: false,
    })
}

fn answered(route: Result<Route, DomainError>) -> Response {
    match route {
        Ok(route) => Json(RouteBody::from(route)).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// `GET /interaction/sign-in/route`: the route before an address is given.
pub(super) async fn route_before_an_address(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(ClientAddress(address)): Extension<ClientAddress>,
    headers: HeaderMap,
) -> Response {
    let application = match pending_application(&state, &tenant, &headers).await {
        Ok(application) => application,
        Err(error) => return Problem::from(error).into_response(),
    };
    let question = RouteQuestion {
        application,
        client_address: address,
        given: Given::Nothing,
    };
    answered(route_of(&state, &tenant, question).await)
}

fn invalid_body() -> Response {
    problem(
        StatusCode::UNPROCESSABLE_ENTITY,
        "request.body_invalid",
        "the body names an address or a domain, one of them, of at most 255 characters",
    )
}

/// `POST /interaction/sign-in/route`: the route of the address typed, or
/// of a domain alone, for the sign-in of this browser.
pub(super) async fn route_of_what_was_given(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let Some(handle) = handle(&headers) else {
        return no_sign_in();
    };
    if !csrf_is_valid(&headers, state.digest.as_ref(), &handle) {
        return problem(
            StatusCode::FORBIDDEN,
            "request.csrf_token_invalid",
            "the request is missing its CSRF token, or the token is wrong",
        );
    }
    let Ok(asked) = serde_json::from_slice::<AskedBody>(&bytes) else {
        return invalid_body();
    };
    let given = match (&asked.address, &asked.domain) {
        (Some(address), None) if address.chars().count() <= LONGEST_GIVEN => {
            Given::Address(address)
        }
        (None, Some(domain)) if domain.chars().count() <= LONGEST_GIVEN => Given::Domain(domain),
        _ => return invalid_body(),
    };
    let origin = match state
        .authentication
        .origin(&tenant, handle.id, handle.secret.expose())
        .await
    {
        Ok(origin) => origin,
        Err(error) => return Problem::from(error).into_response(),
    };
    let question = RouteQuestion {
        application: origin.application,
        client_address: origin
            .client_address
            .as_deref()
            .and_then(|address| address.parse::<IpAddr>().ok()),
        given,
    };
    answered(route_of(&state, &tenant, question).await)
}
