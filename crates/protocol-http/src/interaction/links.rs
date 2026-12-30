//! A signed-in person's links to identities of other providers: listing
//! them, linking another after proving both, and unlinking one that is not
//! their last way in.
//!
//! Specified in `docs/api/interaction-api.md`, "Linked identities". The
//! rules are the federation context's; beginning a link and unlinking need
//! a recent sign-in, checked here before anything else is read.

use super::factors::recently_signed_in;
use super::{CallbackBody, InteractionState, parameter, signed_in, signed_in_to_change, written};
use crate::address::RequestAddress;
use crate::problem::Problem;
use axum::extract::rejection::JsonRejection;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use hodor_federation::api::{LinkAnswer, LinkId, LinkingSession};
use hodor_kernel::{DomainError, Secret, TenantContext};
use serde::Serialize;

/// One of the person's links. The subject never leaves the server.
#[derive(Debug, Serialize)]
struct LinkBody {
    id: String,
    provider: String,
    display_name: String,
    linked_at: String,
    last_used_at: String,
}

/// A provider the person may link.
#[derive(Debug, Serialize)]
struct LinkableBody {
    alias: String,
    display_name: String,
    kind: &'static str,
}

#[derive(Debug, Serialize)]
struct LinksBody {
    links: Vec<LinkBody>,
    providers: Vec<LinkableBody>,
}

#[derive(Debug, Serialize)]
struct LinkedBody {
    status: &'static str,
}

fn provider_not_found() -> Response {
    Problem::from(DomainError::not_found(
        "federation.provider_not_found",
        "there is no such identity provider",
    ))
    .into_response()
}

fn link_not_found() -> Response {
    Problem::from(DomainError::not_found(
        "federation.link_not_found",
        "there is no such link",
    ))
    .into_response()
}

pub(super) async fn list_links(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    let person = match signed_in(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let Some(external) = &state.external else {
        return Json(LinksBody {
            links: Vec::new(),
            providers: Vec::new(),
        })
        .into_response();
    };
    let user = person.session.user_id();
    let (links, providers) = match (
        external.links_of(&tenant, user).await,
        external.linkable(&tenant).await,
    ) {
        (Ok(links), Ok(linkable)) => (links, linkable),
        (Err(error), _) | (_, Err(error)) => return Problem::from(error).into_response(),
    };
    let links = links
        .into_iter()
        .map(|listed| LinkBody {
            id: listed.link.id.to_string(),
            provider: listed.alias,
            display_name: listed.display_name,
            linked_at: written(listed.link.linked_at),
            last_used_at: written(listed.link.last_used_at),
        })
        .collect();
    let providers = providers
        .into_iter()
        .map(|provider| LinkableBody {
            alias: provider.alias,
            display_name: provider.display_name,
            kind: provider.kind.as_str(),
        })
        .collect();
    Json(LinksBody { links, providers }).into_response()
}

pub(super) async fn begin_link(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    parameters: RawPathParams,
    headers: HeaderMap,
) -> Response {
    let person = match recently_signed_in(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let (Some(external), Some(alias)) = (&state.external, parameter(&parameters, "link")) else {
        return provider_not_found();
    };
    match external
        .begin_link(
            &tenant,
            here.sign_in_address(),
            LinkingSession::from_uuid(person.session.id().as_uuid()),
            person.session.user_id(),
            alias,
        )
        .await
    {
        Ok(redirect) => Json(super::RedirectBody { redirect }).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

pub(super) async fn finish_link(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    parameters: RawPathParams,
    headers: HeaderMap,
    // Read after the session: a request without one is told so, whatever it carries.
    body: Result<Json<CallbackBody>, JsonRejection>,
) -> Response {
    let person = match signed_in_to_change(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let Json(body) = match body {
        Ok(body) => body,
        Err(rejection) => return rejection.into_response(),
    };
    let (Some(external), Some(alias)) = (&state.external, parameter(&parameters, "link")) else {
        return Problem::from(DomainError::invalid(
            "federation.link_refused",
            "the identity could not be linked; try again",
        ))
        .into_response();
    };
    let answer = LinkAnswer {
        state: body.state,
        code: body.code.map(Secret::from),
        receipt: body.receipt.map(Secret::from),
    };
    match external
        .finish_link(
            &tenant,
            LinkingSession::from_uuid(person.session.id().as_uuid()),
            person.session.user_id(),
            alias,
            answer,
            person.caller(),
        )
        .await
    {
        Ok(()) => Json(LinkedBody { status: "linked" }).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

pub(super) async fn unlink(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    parameters: RawPathParams,
    headers: HeaderMap,
) -> Response {
    let person = match recently_signed_in(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let (Some(external), Some(link)) = (
        &state.external,
        parameter(&parameters, "link").and_then(|value| value.parse::<LinkId>().ok()),
    ) else {
        return link_not_found();
    };
    let user = person.session.user_id();
    // A password or a passkey is a way in of its own.
    let signs_in_otherwise = match state.accounts.has_password(&tenant, user).await {
        Ok(true) => true,
        Ok(false) => match state.factors.factors(&tenant, user).await {
            Ok(factors) => factors
                .keys
                .iter()
                .any(|key| key.snapshot().discoverable == Some(true)),
            Err(error) => return Problem::from(error).into_response(),
        },
        Err(error) => return Problem::from(error).into_response(),
    };
    match external
        .unlink_own(&tenant, user, link, signs_in_otherwise, person.caller())
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}
