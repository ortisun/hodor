# Connect people, services and agents over MCP

Hodor exposes two tools over [MCP Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http). Each request carries its own OAuth access token. No session affinity, separate gateway or access to the Admin API is needed.

| Tool | OAuth scope | Result |
| --- | --- | --- |
| `hodor_whoami` | `mcp:identity` | The tenant, subject, principal kind, client and application identified by this token |
| `hodor_check_access` | `mcp:check` | The caller's access decision for a resource and action in the client application's namespace |

The subject always comes from the token. The client cannot supply a tenant, subject, policy, asserted attributes or application ID. The check evaluates a policy and never performs the action. Treat only `ALLOW` as permission. A denied action, missing policy or unavailable engine must never become an approval in the agent. Keep fail-open actions empty on sensitive applications and enforce access again where the action actually runs.

## Enable the endpoint

Set `HODOR_MCP_ENABLED=true` on the server with `HODOR_SECRET_KEYS` configured, or use `--set mcp.enabled=true` with the [Helm chart](install-on-kubernetes.md). Use a server image built from a revision containing MCP. The feature is off by default. Use HTTPS outside loopback development. The public origin comes from `HODOR_PUBLIC_URL` or a verified tenant host.

For a tenant named `acme`, the canonical MCP URL is `https://login.example.com/t/acme/mcp`. On a verified host it is `https://acme.example.com/mcp`. Use the same origin for discovery, authorization, token issuance and API calls.

## Register the resource and clients

Register the MCP audience once in the tenant. The application holding this audience describes MCP itself. Each calling client belongs to the business application whose policies it may query. For example, use the Payroll application for questions about Payroll invoices. It must have a resource server and a policy binding for access checks.

```bash
hodor-cli application add --tenant acme --name 'Hodor MCP' --first-party
# Set MCP_APP to the application ID printed above.
hodor-cli resource-server add --tenant acme --application "$MCP_APP" \
  --audience https://login.example.com/t/acme/mcp --name 'Hodor MCP' \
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
