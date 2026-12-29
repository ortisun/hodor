//! Browser logout for a SAML application. Only a signed request naming
//! the exact participant of this browser's session may end that session.
use crate::{
    FrontChannel, RequestAddress, SamlIdp,
    form_post::escaped,
    interaction::{SESSION_COOKIE, cookie},
    logout::forget_session,
};
use axum::{
    Extension,
    extract::{RawQuery, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hodor_federation::api::{
    SamlBrowserRequest, SamlLogoutRedirect, SamlLogoutRequest, saml_request_id, signing_keys,
};
use hodor_kernel::{
    Actor, Caller, Clock, CorrelationId, RandomSource, SealedSecret, Secret, SecretBox,
    TenantContext,
};
use hodor_keys::api::{KeyAlgorithm, KeyService};
use hodor_oauth::api::{ApplicationService, SamlClientId, frame_sources};
use hodor_session::api::SessionId;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const SESSION: &str = "oauth.saml_participant";
const FRAME: &str = "oauth.saml_logout_frame";
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const BAD: StatusCode = StatusCode::BAD_REQUEST;

/// The services used to notify SAML applications on a browser sign-out.
#[derive(Clone)]
pub struct SamlLogout {
    pub applications: ApplicationService,
    pub keys: KeyService,
    pub secrets: Arc<dyn SecretBox>,
    pub random: Arc<dyn RandomSource>,
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for SamlLogout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SamlLogout").finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
struct Binding {
    session: String,
    client: String,
    subject: String,
    format: String,
    index: String,
}

impl SamlLogout {
    fn fresh(&self) -> String {
        let mut bytes = [0; 20];
        self.random.fill(&mut bytes);
        saml_request_id(bytes)
    }

    pub(crate) async fn binding(
        &self,
        tenant: &TenantContext,
        session: SessionId,
        client: SamlClientId,
        subject: &str,
        format: &str,
        index: &str,
    ) -> Result<SealedSecret, StatusCode> {
        let bytes = serde_json::to_vec(&Binding {
            session: session.to_string(),
            client: client.to_string(),
            subject: subject.to_owned(),
            format: format.to_owned(),
            index: index.to_owned(),
        })
        .map_err(|_| UNAVAILABLE)?;
        self.secrets
            .seal(tenant, SESSION, &Secret::from(bytes))
            .await
            .map_err(|_| UNAVAILABLE)
    }

    async fn read(
        &self,
        tenant: &TenantContext,
        session: SessionId,
        client: SamlClientId,
        sealed: &SealedSecret,
    ) -> Option<Binding> {
        let data = self.secrets.open(tenant, SESSION, sealed).await.ok()?;
        let binding: Binding = serde_json::from_slice(data.expose()).ok()?;
        (binding.session == session.to_string() && binding.client == client.to_string())
            .then_some(binding)
    }

    async fn signed(
        &self,
        tenant: &TenantContext,
        message: SamlLogoutRedirect,
    ) -> Result<String, StatusCode> {
        let signature = self
            .keys
            .sign(tenant, KeyAlgorithm::Rs256, message.signing_input())
            .await
            .map_err(|_| UNAVAILABLE)?;
        Ok(message.signed(&signature.bytes))
    }

    pub(crate) async fn frames(
        &self,
        tenant: &TenantContext,
        issuer: &str,
        session: SessionId,
        except: Option<SamlClientId>,
    ) -> Vec<String> {
        let mut frames = Vec::new();
        let Ok(peers) = self.applications.saml_participants(tenant, session).await else {
            tracing::warn!("could not read SAML session participants");
            return frames;
        };
        for (peer, sealed) in peers {
            if except == Some(peer.id) {
                continue;
            }
            let Some(address) = peer.single_logout_service else {
                continue;
            };
            let Some(binding) = self.read(tenant, session, peer.id, &sealed).await else {
                continue;
            };
            let request = SamlLogoutRequest {
                id: self.fresh(),
                issuer: format!("{issuer}/saml/idp/metadata"),
                subject: binding.subject,
                format: binding.format,
                index: binding.index,
            };
            if let Ok(url) = self
                .signed(
                    tenant,
                    SamlLogoutRedirect::request(&request, &address, self.clock.now()),
                )
                .await
            {
                frames.push(url);
            }
        }
        frames
    }

    // Redirect URLs include NameIDs. Do not persist them in clear text
    // with the short-lived OpenID Connect frame list.
    pub(crate) async fn sealed_frames(
        &self,
        tenant: &TenantContext,
        issuer: &str,
        session: SessionId,
    ) -> Vec<String> {
        let mut stored = Vec::new();
        for url in self.frames(tenant, issuer, session, None).await {
            if let Ok(sealed) = self
                .secrets
                .seal(tenant, FRAME, &Secret::from(url.into_bytes()))
                .await
            {
                stored.push(format!(
                    "saml:{}",
                    URL_SAFE_NO_PAD.encode(sealed.as_bytes())
                ));
            }
        }
        stored
    }
    pub(crate) async fn open_frames(
        &self,
        tenant: &TenantContext,
        stored: Vec<String>,
    ) -> Vec<String> {
        let mut frames = Vec::new();
        for value in stored {
            if let Some(encoded) = value.strip_prefix("saml:") {
                if let Ok(bytes) = URL_SAFE_NO_PAD.decode(encoded)
                    && let Ok(data) = self
                        .secrets
                        .open(tenant, FRAME, &SealedSecret::from_stored(bytes))
                        .await
                    && let Ok(url) = std::str::from_utf8(data.expose())
                {
                    frames.push(url.to_owned());
                }
            } else {
                frames.push(value);
            }
        }
        frames
    }
}

pub(crate) async fn logout(
    State(state): State<SamlIdp>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Result<Response, StatusCode> {
    let front = state.front_channel.as_ref().ok_or(UNAVAILABLE)?;
    let slo = &front.saml;
    let incoming = SamlBrowserRequest::parse(&raw.ok_or(BAD)?, true).ok_or(BAD)?;
    let entity = incoming.logout_issuer().ok_or(BAD)?;
    let origin = here.issuer(&state.public_url);
    let token = cookie(&headers, SESSION_COOKIE).ok_or(StatusCode::UNAUTHORIZED)?;
    let session = state
        .sessions
        .find_by_token(&tenant, token)
        .await
        .map_err(|_| UNAVAILABLE)?
        .filter(|s| s.snapshot().host.as_deref() == tenant.host())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let (client, sealed) = state
        .applications
        .saml_participants(&tenant, session.id())
        .await
        .map_err(|_| UNAVAILABLE)?
        .into_iter()
        .find(|(c, _)| c.entity_id == entity)
        .ok_or(BAD)?;
    let destination = client.single_logout_service.as_deref().ok_or(BAD)?;
    let pins = signing_keys(&client.signing_certificates).map_err(|_| BAD)?;
    let message = incoming
        .logout(&format!("{origin}/saml/idp/slo"), state.clock.now(), &pins)
        .ok_or(BAD)?;
    let binding = slo
        .read(&tenant, session.id(), client.id, &sealed)
        .await
        .ok_or(UNAVAILABLE)?;
    if message.issuer != entity
        || message.subject != binding.subject
        || message.format != binding.format
        || message.index != binding.index
    {
        return Err(BAD);
    }
    if !state
        .applications
        .claim_saml_logout(&tenant, session.id(), &client, &sealed, &message.id)
        .await
        .map_err(|_| UNAVAILABLE)?
    {
        return Err(BAD);
    }
    let caller = Caller {
        actor: Actor::User(session.user_id()),
        correlation_id: CorrelationId::generate(),
    };
    state
        .sessions
        .revoke(&tenant, session.id(), "saml_logout", caller)
        .await
        .map_err(|_| UNAVAILABLE)?;
    let reply = SamlLogoutRedirect::response(
        &slo.fresh(),
        &format!("{origin}/saml/idp/metadata"),
        destination,
        &message.id,
        slo.clock.now(),
        incoming.relay(),
    );
    let mut response = finish(front, &tenant, &origin, session.id(), client.id, reply)
        .await
        .unwrap_or_else(IntoResponse::into_response);
    forget_session(&mut response, &headers, &here);
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    Ok(response)
}

async fn finish(
    front: &FrontChannel,
    tenant: &TenantContext,
    origin: &str,
    session: SessionId,
    except: SamlClientId,
    reply: SamlLogoutRedirect,
) -> Result<Response, StatusCode> {
    let slo = &front.saml;
    let target = slo.signed(tenant, reply).await?;
    let mut frames = front
        .service
        .frames_for(tenant, origin, session)
        .await
        .unwrap_or_default();
    frames.extend(slo.frames(tenant, origin, session, Some(except)).await);
    if frames.is_empty() {
        return Ok(Redirect::to(&target).into_response());
    }
    let sources = frame_sources(&frames).join(" ");
    let policy =
        format!("default-src 'none'; base-uri 'none'; frame-ancestors 'none'; frame-src {sources}");
    let frames: String = frames
        .iter()
        .map(|url| format!(r#"<iframe hidden src="{}"></iframe>"#, escaped(url)))
        .collect();
    let target = escaped(&target);
    let page = format!(
        r#"<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="5;url={target}"><title>Signed out</title>{frames}<a href="{target}">Continue</a>"#
    );
    Ok((
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_owned()),
            (header::CONTENT_SECURITY_POLICY, policy),
        ],
        page,
    )
        .into_response())
}
