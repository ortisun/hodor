//! A tenant's authorities for client certificates, as the administration
//! and console interfaces manage them.
//!
//! Specified in `docs/api/admin-api.md`, "Authorities for client
//! certificates". The rules are the OAuth context's; these handlers
//! translate them.

use super::{Shared, authorize, body, failed, parameter, respond, written};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json};
use hodor_kernel::{DomainError, TenantContext};
use hodor_oauth::api::{ClientCertificateAuthority, ClientCertificateAuthorityId, pem_of};
use serde::{Deserialize, Serialize};

const AUTHORITIES: &str = "/client-certificate-authorities";
const AUTHORITY: &str = "/client-certificate-authorities/{authority_id}";

pub(super) fn routes() -> Router<Shared> {
    Router::new().route(AUTHORITIES, get(list).post(add)).route(
        "/client-certificate-authorities/{authority}",
        get(read).delete(remove),
    )
}

fn not_found() -> Box<Response> {
    failed(DomainError::not_found(
        "oauth.client_certificate_authority_not_found",
        "the tenant has no such authority for client certificates",
    ))
}

#[derive(Debug, Serialize)]
struct AuthorityBody {
    id: String,
    name: String,
    subject: String,
    issuer: String,
    not_before: String,
    not_after: String,
    fingerprint: String,
    certificate: String,
    added_at: String,
}

impl From<&ClientCertificateAuthority> for AuthorityBody {
    fn from(authority: &ClientCertificateAuthority) -> Self {
        let certificate = &authority.certificate;
        Self {
            id: authority.id.to_string(),
            name: authority.name.clone(),
            subject: certificate.subject.clone(),
            issuer: certificate.issuer.clone(),
            not_before: written(certificate.not_before),
            not_after: written(certificate.not_after),
            fingerprint: certificate.fingerprint.clone(),
            certificate: pem_of(&certificate.der),
            added_at: written(authority.added_at),
        }
    }
}

#[derive(Debug, Serialize)]
struct Items {
    items: Vec<AuthorityBody>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewAuthorityBody {
    name: String,
    certificate: String,
}

async fn list(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", AUTHORITIES).await?;
            let authorities = state
                .client_certificate_authorities
                .list(&tenant)
                .await
                .map_err(failed)?;
            let items = authorities.iter().map(AuthorityBody::from).collect();
            Ok(Json(Items { items }).into_response())
        }
        .await,
    )
}

async fn add(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "POST", AUTHORITIES).await?;
            let given: NewAuthorityBody = body(&bytes)?;
            let authority = state
                .client_certificate_authorities
                .add(&tenant, &given.name, &given.certificate, caller)
                .await
                .map_err(failed)?;
            Ok((StatusCode::CREATED, Json(AuthorityBody::from(&authority))).into_response())
        }
        .await,
    )
}

async fn read(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", AUTHORITY).await?;
            let id: ClientCertificateAuthorityId =
                parameter(&parameters, "authority").ok_or_else(not_found)?;
            let authority = state
                .client_certificate_authorities
                .get(&tenant, id)
                .await
                .map_err(failed)?;
            Ok(Json(AuthorityBody::from(&authority)).into_response())
        }
        .await,
    )
}

async fn remove(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "DELETE", AUTHORITY).await?;
            let id: ClientCertificateAuthorityId =
                parameter(&parameters, "authority").ok_or_else(not_found)?;
            state
                .client_certificate_authorities
                .remove(&tenant, id, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}
