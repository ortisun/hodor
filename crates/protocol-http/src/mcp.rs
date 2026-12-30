//! Stateless MCP transport and OAuth protected resource for a tenant.
//! See docs/operations/mcp.md. The caller can only ask about itself.
use crate::RequestAddress;
use crate::authorization_api::{AuthorizationApiState, answer};
use crate::bearer::{challenge_for, credentials, with_dpop_nonce};
use crate::request::current_request_id;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use hodor_authorization::api::{
    Action, ApplicationReference, Attributes, AuthorizationRequest, EvaluationContext, Namespace,
    Resource, Subject, SubjectKind,
};
use hodor_kernel::TenantContext;
use hodor_oauth::api::{BearerRefusal, ForwardedIdentity, ResourceCaller};
use serde::Deserialize;
use serde_json::{Value, json};

const IDENTITY: &str = "mcp:identity";
const CHECK: &str = "mcp:check";
const MODERN: &str = "2026-07-28";
const LEGACY: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];
const VERSION: &str = "mcp-protocol-version";

/// Mount inside the tenant router. No server-side MCP sessions are kept.
/// GET on the MCP endpoint returns 405 because there is no event stream.
pub fn mcp_routes(state: AuthorizationApiState) -> Router {
    Router::new()
        .route("/mcp", post(handle))
        .route("/.well-known/oauth-protected-resource/mcp", get(metadata))
        .with_state(state)
}

async fn metadata(
    State(state): State<AuthorizationApiState>,
    Extension(here): Extension<RequestAddress>,
) -> Json<Value> {
    Json(json!({
        "resource": here.url(&state.public_url, "/mcp"),
        "authorization_servers": [here.issuer(&state.public_url)],
        "scopes_supported": [IDENTITY, CHECK],
        "bearer_methods_supported": ["header"]
    }))
}

async fn refused(
    state: &AuthorizationApiState,
    tenant: &TenantContext,
    here: &RequestAddress,
    dpop: bool,
    refusal: BearerRefusal,
    scope: &str,
) -> Response {
    let (status, mut challenge) = challenge_for(dpop, refusal, scope, "MCP");
    let metadata = format!(
        "{}/.well-known/oauth-protected-resource{}/mcp",
        here.origin(&state.public_url),
        here.base()
    );
    challenge.push_str(if challenge.contains(' ') { ", " } else { " " });
    challenge.push_str(&format!("resource_metadata=\"{metadata}\""));
    if refusal == BearerRefusal::Missing {
        challenge.push_str(&format!(", scope=\"{scope}\""));
    }
    let mut response = status.into_response();
    if let Ok(value) = HeaderValue::from_str(&challenge) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, value);
    }
    if refusal == BearerRefusal::UseDpopNonce {
        return with_dpop_nonce(
            response,
            state.access.dpop_nonce(tenant).await.ok().flatten(),
        );
    }
    response
}

fn rpc_error(status: StatusCode, id: &Value, code: i32, message: &str) -> Response {
    (
        status,
        Json(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})),
    )
        .into_response()
}

fn invalid_params(id: &Value) -> Response {
    rpc_error(StatusCode::BAD_REQUEST, id, -32602, "Invalid parameters")
}

fn single<'a>(headers: &'a HeaderMap, key: &str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(key).iter();
    let value = values
        .next()
        .map(|v| v.to_str())
        .transpose()
        .map_err(|_| ())?;
    if values.next().is_some() {
        return Err(());
    }
    Ok(value)
}

fn accepts(headers: &HeaderMap, media: &str) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|h| h.split(','))
        .any(|range| {
            let mut parts = range.split(';');
            parts
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case(media))
                && !parts.any(|p| {
                    p.trim()
                        .strip_prefix("q=")
                        .is_some_and(|q| q.parse::<f32>().unwrap_or(0.0) <= 0.0)
                })
        })
}

async fn handle(
    State(state): State<AuthorizationApiState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    forwarded: Option<Extension<ForwardedIdentity>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    match single(&headers, "origin") {
        Ok(None) => {}
        Ok(Some(origin)) if origin == here.origin(&state.public_url) => {}
        _ => return StatusCode::FORBIDDEN.into_response(),
    }
    let auth = match credentials(&headers) {
        Ok(auth) if single(&headers, "authorization").is_ok() => auth,
        Ok(_) => {
            return refused(
                &state,
                &tenant,
                &here,
                false,
                BearerRefusal::InvalidToken("ambiguous credentials"),
                IDENTITY,
            )
            .await;
        }
        Err((why, dpop)) => return refused(&state, &tenant, &here, dpop, why, IDENTITY).await,
    };
    let url = here.url(&state.public_url, "/mcp");
    let caller = match state
        .access
        .caller_presented(
            &tenant,
            &here.issuer(&state.public_url),
            &url,
            auth.token,
            auth.presentation("POST", &url),
            forwarded.as_ref().map(|Extension(v)| v),
        )
        .await
    {
        Ok(Ok(caller)) => caller,
        Ok(Err(why)) => return refused(&state, &tenant, &here, auth.dpop, why, IDENTITY).await,
        Err(error) => {
            tracing::error!(%error, "MCP token validation failed");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    if !caller.has_scope(IDENTITY) && !caller.has_scope(CHECK) {
        return refused(
            &state,
            &tenant,
            &here,
            auth.dpop,
            BearerRefusal::InsufficientScope,
            IDENTITY,
        )
        .await;
    }
    if !matches!(single(&headers,"content-type"), Ok(Some(v)) if v.split(';').next().is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json")))
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    if !accepts(&headers, "application/json") || !accepts(&headers, "text/event-stream") {
        return StatusCode::NOT_ACCEPTABLE.into_response();
    }
    let Ok(message) = serde_json::from_slice::<Value>(&bytes) else {
        return rpc_error(StatusCode::BAD_REQUEST, &Value::Null, -32700, "Parse error");
    };
    let call = match Call::parse(&headers, &message) {
        Ok(call) => call,
        Err(response) => return *response,
    };
    if let Some(tool) = call.tool
        && !caller.has_scope(tool.scope())
    {
        return refused(
            &state,
            &tenant,
            &here,
            auth.dpop,
            BearerRefusal::InsufficientScope,
            tool.scope(),
        )
        .await;
    }
    call.respond(&state, &tenant, &here, &caller).await
}

#[derive(Clone, Copy)]
enum Tool {
    Identity,
    Check,
}

impl Tool {
    fn name(self) -> &'static str {
        match self {
            Self::Identity => "hodor_whoami",
            Self::Check => "hodor_check_access",
        }
    }
    fn scope(self) -> &'static str {
        match self {
            Self::Identity => IDENTITY,
            Self::Check => CHECK,
        }
    }
    fn definition(self) -> Value {
        let (description, schema) = match self {
            Self::Identity => (
                "Identify the authenticated caller without returning credentials.",
                json!({"type":"object","properties":{},"additionalProperties":false}),
            ),
            Self::Check => (
                "Check the caller's permission on a resource in its own application. Does not perform the action.",
                json!({"type":"object","properties":{
                    "resource_type":{"type":"string","minLength":1,"maxLength":64},
                    "resource_id":{"type":"string","minLength":1,"maxLength":255},
                    "action":{"type":"string","minLength":1,"maxLength":64}
                },"required":["resource_type","action"],"additionalProperties":false}),
            ),
        };
        json!({"name":self.name(),"description":description,"inputSchema":schema,
            "annotations":{"readOnlyHint":true,"openWorldHint":false}})
    }
}
const TOOLS: [Tool; 2] = [Tool::Identity, Tool::Check];

struct Call<'a> {
    method: &'a str,
    id: &'a Value,
    params: &'a Value,
    tool: Option<Tool>,
    modern: bool,
}

impl<'a> Call<'a> {
    fn parse(headers: &HeaderMap, message: &'a Value) -> Result<Self, Box<Response>> {
        let invalid = || {
            Box::new(rpc_error(
                StatusCode::BAD_REQUEST,
                &Value::Null,
                -32600,
                "Invalid request",
            ))
        };
        let method = message["method"].as_str().ok_or_else(invalid)?;
        if message["jsonrpc"] != "2.0"
            || message.get("result").is_some()
            || message.get("error").is_some()
            || message.get("params").is_some_and(|p| !p.is_object())
        {
            return Err(invalid());
        }
        let id = &message["id"];
        if !id.is_string() && !id.is_i64() && !id.is_u64() {
            if message.get("id").is_none() && method.starts_with("notifications/") {
                return Err(Box::new(StatusCode::ACCEPTED.into_response()));
            }
            return Err(invalid());
        }
        let params = &message["params"];
        let modern = version(headers, method, id, params)?;
        let tool = if method == "tools/call" {
            let name = params["name"]
                .as_str()
                .ok_or_else(|| Box::new(invalid_params(id)))?;
            Some(
                TOOLS
                    .into_iter()
                    .find(|t| t.name() == name)
                    .ok_or_else(|| Box::new(invalid_params(id)))?,
            )
        } else {
            None
        };
        Ok(Self {
            method,
            id,
            params,
            tool,
            modern,
        })
    }

    async fn respond(
        &self,
        state: &AuthorizationApiState,
        tenant: &TenantContext,
        here: &RequestAddress,
        caller: &ResourceCaller,
    ) -> Response {
        let info = json!({"name":"hodor","version":env!("CARGO_PKG_VERSION")});
        let mut result = match self.method {
            "initialize" if !self.modern => {
                let Some(requested) = self.params["protocolVersion"].as_str() else {
                    return invalid_params(self.id);
                };
                if !self.params["capabilities"].is_object()
                    || !self.params["clientInfo"].is_object()
                {
                    return invalid_params(self.id);
                }
                let selected = if LEGACY.contains(&requested) {
                    requested
                } else {
                    LEGACY[0]
                };
                json!({"protocolVersion":selected,"capabilities":{"tools":{}},"serverInfo":info})
            }
            "server/discover" if self.modern => {
                json!({"supportedVersions":[MODERN,LEGACY[0],LEGACY[1],LEGACY[2]],"capabilities":{"tools":{}}})
            }
            "ping" => json!({}),
            "tools/list" => {
                if self.params.get("cursor").is_some() {
                    return invalid_params(self.id);
                }
                let tools: Vec<_> = TOOLS
                    .into_iter()
                    .filter(|t| caller.has_scope(t.scope()))
                    .map(Tool::definition)
                    .collect();
                json!({"tools":tools})
            }
            "tools/call" => {
                let args = self
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let Some(tool) = self.tool else {
                    return invalid_params(self.id);
                };
                let Some(body) = invoke(tool, state, tenant, here, caller, args).await else {
                    return invalid_params(self.id);
                };
                json!({"content":[{"type":"text","text":body.to_string()}],"structuredContent":body,"isError":false})
            }
            _ => return rpc_error(StatusCode::NOT_FOUND, self.id, -32601, "Method not found"),
        };
        if self.modern {
            result["resultType"] = json!("complete");
            result["_meta"] = json!({"io.modelcontextprotocol/serverInfo":info});
        }
        Json(json!({"jsonrpc":"2.0","id":self.id,"result":result})).into_response()
    }
}

/// Legacy clients negotiate during initialize. Modern clients carry their
/// metadata and its routing mirrors on every request.
fn version(
    headers: &HeaderMap,
    method: &str,
    id: &Value,
    params: &Value,
) -> Result<bool, Box<Response>> {
    let mismatch = || {
        Box::new(rpc_error(
            StatusCode::BAD_REQUEST,
            id,
            -32020,
            "Header mismatch",
        ))
    };
    let supplied = single(headers, VERSION).map_err(|()| mismatch())?;
    let meta = &params["_meta"];
    let body_version = meta.get("io.modelcontextprotocol/protocolVersion");
    let method_header = single(headers, "mcp-method").map_err(|()| mismatch())?;
    let name_header = single(headers, "mcp-name").map_err(|()| mismatch())?;
    let name = if method == "tools/call" {
        params["name"].as_str()
    } else {
        None
    };
    if method_header.is_some_and(|m| m != method) || (name_header.is_some() && name_header != name)
    {
        return Err(mismatch());
    }
    if body_version.is_none() && supplied.is_none_or(|v| LEGACY.contains(&v)) {
        return Ok(false);
    }
    let Some(protocol) = supplied else {
        return Err(mismatch());
    };
    if protocol != MODERN {
        return Err(Box::new((StatusCode::BAD_REQUEST, Json(json!({
            "jsonrpc":"2.0","id":id,"error":{"code":-32022,"message":"Unsupported protocol version",
            "data":{"requested":protocol,"supported":[MODERN, LEGACY[0], LEGACY[1], LEGACY[2]]}}
        }))).into_response()));
    }
    if body_version.and_then(Value::as_str) != Some(protocol)
        || method_header != Some(method)
        || name_header != name
    {
        return Err(mismatch());
    }
    let info = &meta["io.modelcontextprotocol/clientInfo"];
    if !info["name"].is_string()
        || !info["version"].is_string()
        || !meta["io.modelcontextprotocol/clientCapabilities"].is_object()
    {
        return Err(Box::new(invalid_params(id)));
    }
    Ok(true)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckArguments {
    resource_type: String,
    resource_id: Option<String>,
    action: String,
}

fn question(caller: &ResourceCaller, args: CheckArguments) -> Option<AuthorizationRequest> {
    let server = caller.resource_server.as_ref()?;
    let namespace = Namespace::parse(server.audience().as_str()).ok()?;
    if namespace.is_administration() {
        return None;
    }
    let subject = if caller.subject == caller.client_id.to_string() {
        Subject::new(SubjectKind::Client, &caller.subject).ok()?
    } else {
        // Pairwise identifiers are not internal user IDs. Never resolve a
        // caller-supplied string or let an unknown user match a broad policy.
        Subject::user(caller.subject.parse().ok()?)
    };
    Some(AuthorizationRequest {
        namespace,
        subject,
        asserted: Attributes::none(),
        resource: Resource::new(
            &args.resource_type,
            args.resource_id.as_deref(),
            Attributes::none(),
        )
        .ok()?,
        action: Action::parse(&args.action).ok()?,
        context: EvaluationContext {
            attributes: Attributes::none(),
            correlation_id: current_request_id(),
            application: Some(
                ApplicationReference::parse(&caller.application_id.to_string()).ok()?,
            ),
            organization: None,
        },
    })
}

async fn invoke(
    tool: Tool,
    state: &AuthorizationApiState,
    tenant: &TenantContext,
    here: &RequestAddress,
    caller: &ResourceCaller,
    args: Value,
) -> Option<Value> {
    match tool {
        Tool::Identity if args.as_object()?.is_empty() => {
            let kind = caller.principal_kind.as_deref().unwrap_or_else(|| {
                if caller.subject == caller.client_id.to_string() {
                    "client"
                } else {
                    "user"
                }
            });
            Some(
                json!({"tenant":here.slug(),"subject":caller.subject,"principal_kind":kind,
                "client_id":caller.client_id.to_string(),"application_id":caller.application_id.to_string()}),
            )
        }
        Tool::Identity => None,
        Tool::Check => {
            if args.get("resource_id").is_some_and(Value::is_null) {
                return None;
            }
            let request = question(caller, serde_json::from_value(args).ok()?)?;
            let decision = state.evaluation.evaluate(tenant, &request).await;
            Some(Value::Object(answer(&decision, false)))
        }
    }
}
