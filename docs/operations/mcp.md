# Connect people, services and agents over MCP

Hodor exposes two tools over [MCP Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http). Each request carries its own OAuth access token. No session affinity, separate gateway or access to the Admin API is needed.

| Tool | OAuth scope | Result |
| --- | --- | --- |
| `hodor_whoami` | `mcp:identity` | The tenant, subject, principal kind, client and application identified by this token |
| `hodor_check_access` | `mcp:check` | The caller's access decision for a resource and action in the client application's namespace |

The subject always comes from the token. The client cannot supply a tenant, subject, policy, asserted attributes or application ID. The check evaluates a policy and never performs the action. Treat only `ALLOW` as permission. A denied action, missing policy or unavailable engine must never become an approval in the agent. Keep fail-open actions empty on sensitive applications and enforce access again where the action actually runs.

## Enable the endpoint

Set `HODOR_MCP_ENABLED=true` on the server with `HODOR_SECRET_KEYS` configured, or use `--set mcp.enabled=true` with the [Helm chart](install-on-kubernetes.md). Use a server image built from a revision containing MCP. The feature is off by default. Use an HTTPS public origin in `HODOR_PUBLIC_URL` or a verified tenant host. The registered MCP audience must use HTTPS even in development. You can terminate TLS at a local reverse proxy.

For a tenant named `acme`, the canonical MCP URL is `https://login.example.com/tenants/acme/mcp`. On a verified host it is `https://acme.example.com/mcp`. Use the same origin for discovery, authorization, token issuance and API calls.

## Register the resource and clients

Register the MCP audience once in the tenant. The application holding this audience describes MCP itself. Each calling client belongs to the business application whose policies it may query. For example, use the Payroll application for questions about Payroll invoices. It must have a resource server and a policy binding for access checks.

```bash
hodor-cli application add --tenant acme --name 'Hodor MCP' --first-party
# Set MCP_APP to the application ID printed above.
hodor-cli resource-server add --tenant acme --application "$MCP_APP" \
  --audience https://login.example.com/tenants/acme/mcp --name 'Hodor MCP' \
  --scope 'mcp:identity=Read my identity' --scope 'mcp:check=Check my permissions'
```

**People** use a pre-registered client with the authorization code grant, PKCE S256 and an exact redirect URI. Set `APP` to the business application ID and use the callback registered by your MCP client.

```bash
hodor-cli client add --tenant acme --application "$APP" --name 'Desktop' \
  --type public --grant authorization_code --redirect-uri http://127.0.0.1:8765/callback \
  --scope mcp:identity --scope mcp:check
```

Send the MCP URL as `resource` and request only the needed scopes. Sign in in the browser and exchange the code with the original verifier. Use the access token for MCP. A pairwise subject may be displayed by the identity tool but cannot be resolved to a local user for authorization.

**Systems and agents** use a separate confidential client for each workload. Assign an owner, select either a service account or an agent, then bind its ID to the client.

```bash
hodor-cli service-account create --tenant acme --name 'Payroll job' --owner "$OWNER"
hodor-cli agent create --tenant acme --name 'Payroll assistant' --owner "$OWNER"
# Run once per workload, with its own principal ID and name.
hodor-cli client add --tenant acme --application "$APP" --name "$NAME" \
  --type confidential --grant client_credentials --principal "$PRINCIPAL" \
  --scope mcp:identity --scope mcp:check
```

Keep the client secret in a secret manager. Assign business roles to the workload independently of its tool scopes. An unbound client acts as a client principal. Use a person's authorization flow when the caller should act as that person.

## Call the tools

For a confidential client with a secret, set `CLIENT_ID` and enter the secret at curl's password prompt. Run this in a private shell with tracing disabled. Never put access tokens in the URL, source control, prompts or a shared MCP configuration file.

```bash
set -o pipefail
issuer=https://login.example.com/tenants/acme
export HODOR_MCP_URL="$issuer/mcp"
HODOR_MCP_TOKEN=$(curl --fail --silent --show-error --user "$CLIENT_ID" \
  --data-urlencode grant_type=client_credentials \
  --data-urlencode "resource=$HODOR_MCP_URL" \
  --data-urlencode 'scope=mcp:identity mcp:check' \
  "$issuer/oauth2/token" | jq -er .access_token)
export HODOR_MCP_TOKEN
uv run --with 'mcp==1.30.0' deploy/demo/mcp_client.py
unset HODOR_MCP_TOKEN
```

The example uses the official Python SDK to initialize, list tools and call those visible to the token. A desktop client can instead use the HTTP server URL and its pre-registered public client ID. The server accepts a single Authorization header. It validates issuer, signature, expiration, audience, revocation, enabled client and application, and any required proof or certificate. A personal access token, API key or ID token is not an MCP access token.

For an authenticated client that has negotiated version `2025-11-25`, a check looks like this.

```http
POST /tenants/acme/mcp HTTP/1.1
Host: login.example.com
Authorization: Bearer <access token>
Content-Type: application/json
Accept: application/json, text/event-stream
MCP-Protocol-Version: 2025-11-25

{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"hodor_check_access","arguments":{"resource_type":"invoice","resource_id":"42","action":"approve"}}}
```

The tool returns JSON in `result.structuredContent` and the same information as text. An access check returns the [Authorization API decision](../api/api-spec.md#authorization-api) without matched policies. An application using Open Policy Agent follows its existing binding. To test denial, use a second identity without the invoice approver role. The RPC should succeed with decision `DENY`. Removing `mcp:check` from the token instead removes the tool from the list and returns HTTP 403 on a direct call.

## Discovery and interoperability

- Read `/.well-known/oauth-protected-resource/tenants/acme/mcp` for the resource, supported scopes and authorization server. For a tenant on its own host use `/.well-known/oauth-protected-resource/mcp`.
- Read `/.well-known/oauth-authorization-server/tenants/acme` or `/tenants/acme/.well-known/openid-configuration` for the authorization and token endpoints. The first unauthenticated POST includes `resource_metadata` in the challenge.
- The endpoint accepts single JSON-RPC messages with JSON responses. Legacy clients use `initialize`, `notifications/initialized`, `ping`, `tools/list` and `tools/call`. Protocol revisions 2025-03-26, 2025-06-18 and 2025-11-25 are supported. Modern clients can use `server/discover` and the per-request metadata and routing headers of revision 2026-07-28. There is no persistent event stream. GET returns 405.
- A browser origin, when supplied, must match the public origin. Use a backend for cross-origin integrations. The server applies the existing Authorization API request limits to MCP calls.
- HTTP 401 indicates missing or invalid credentials. Check the resource URL and issuer before obtaining a fresh token. HTTP 403 indicates an invalid origin or a missing tool scope. HTTP 406 or 415 indicates incompatible transport headers. JSON-RPC error `-32602` indicates invalid arguments, an unknown tool, or a check without a usable subject or resource server.

For a local integration test with a disposable PostgreSQL database, start Docker and run the following from the repository root.

```bash
uv run --with 'mcp==1.30.0' cargo test --locked -p hodor-server --test workloads mcp:: -- --include-ignored
```
