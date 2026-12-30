# Hodor on Kubernetes

Use this chart to install Hodor, attach an authorization adapter to an existing Hodor installation, or deploy the [cert-manager issuer](../../../../docs/operations/hodor-cert-manager-issuer.md). The adapter exposes Envoy's gRPC v3 authorization service on port 9191. A proxy sends a check, the adapter validates the credential and maps the route, and Hodor evaluates the application's policy. Only an explicit allow lets the request reach the application.

Run the commands below from the repository root. Start with Kubernetes 1.27+, Helm 3+, kubectl and the CRDs for your chosen mesh. Install the control plane and enroll the protected workloads first. The release needs permissions in every namespace where it creates a resource.

## Optional sign-in location

To show a country and region in session history, place an operator-supplied city or country database named `geolocation.mmdb` in an existing persistent volume. Use a claim that every server replica can mount concurrently. Set this in your values file.

```yaml
server:
  geolocationClaim: hodor-locations
```

Only the servers mount the claim, read-only. Budget memory for the database and for a second copy during reload. Leave the setting empty to disable lookup. See [database validation and sign-in signals](../../../../docs/operations/deployment.md#approximate-sign-in-location).

## Validate an upgrade

Helm validates the merged values against [the chart schema](values.schema.json) before rendering. Correct unknown option names, invalid types, ports outside 1–65535 and application routes with lowercase methods. Keep Kubernetes resource fields and annotations in their native format. Quote annotations and numeric image tags. The templates also enforce dependencies between options, such as requiring a token source when an application requires a token.

```bash
chart=deploy/install/helm/hodor
helm lint "$chart" --strict -f my-values.yaml
helm template hodor "$chart" --namespace hodor --is-upgrade -f my-values.yaml > proposed.yaml
kubectl diff -f proposed.yaml
```

Review changes to issuer URLs, selectors, credentials, migration jobs and disruption budgets. Save the current release values in a protected file, take a tested database backup and read the release notes. Use a complete values file for the target version. A Helm rollback alone cannot reverse database changes. Coordinate issuer changes using the migration guide below.

The chart declares Kubernetes 1.27 as its minimum. The rendering tests cover 1.27, 1.32, 1.35 and 1.37. The installation test runs on kind 1.37 with Helm 4. It installs the package, reruns the migration on upgrade, changes the server replica count and enables MCP, then verifies that the server Deployment keeps its identity and both workloads become ready. This checks an upgrade of values within one package. Test the exact source and target versions in staging before a production upgrade.

Run `ruby deploy/install/helm/test-mesh.rb` without a cluster. To run the installation test with a locally built Docker image, use `bash deploy/install/helm/test-upgrade.sh "$chart" hodor:local`. The script creates and deletes its own kind cluster. On a release tag, the workflow verifies the registry signatures, compares the pulled chart to the package just published and runs the same test with the verified server image.

## Enable MCP access

Set `mcp.enabled: true` on a full release to expose `/tenants/{slug}/mcp`. This feature requires the Hodor server. Follow the [MCP guide](../../../../docs/operations/mcp.md) to register the audience and separate clients for people, systems and agents. Read the [issuer migration](../../../../docs/operations/tenant-endpoints.md) before upgrading. To let a public client identify itself by an approved HTTPS URL, configure [client document bindings](../../../../docs/operations/mcp.md#use-an-approved-client-metadata-url) in `mcp.clientDocuments`.

## Choose a profile

Copy one example and replace its domains, identities, namespaces, labels, client IDs and Secret references. The examples protect `GET /orders/{id}` as action `read` on resource type `order`. A request for `/orders/42` passes the string `42` as the resource ID.

| Profile | What Helm creates | What you configure in the mesh |
| --- | --- | --- |
| [Istio sidecars](../examples/istio.yaml) | Hodor, adapter, `RequestAuthentication` forwarding the original JWT and a `CUSTOM` authorization policy | Merge the [provider](../examples/istiod.yaml) into istiod's existing provider list. Match the Service DNS name, port and provider name. Set `protection.jwksUri` if the default is unreachable. |
| [Linkerd with Envoy Gateway](../examples/linkerd.yaml) | Hodor, adapter, `SecurityPolicy` targeting an existing HTTPRoute and a cross-namespace `ReferenceGrant` when needed | Mesh the gateway. Match the listener certificate SAN to `destination`. Allow only the gateway to reach the application. Direct Linkerd traffic skips this check. |
| [Consul](../examples/consul.yaml) | Adapter, gRPC defaults and HTTP `ServiceDefaults` with required inbound `builtin/ext-authz` | Configure the adapter as an upstream of Orders, permit it in intentions and verify the service URI SAN. Disable `mesh.consulAdapterDefaults` if another controller configures the adapter protocol. Merge the extension manually if another release owns the defaults. |
| [Kuma](../examples/kuma.yaml) | Adapter and inbound `MeshProxyPatch` in the control plane namespace | Enable mTLS. Mark Orders as HTTP and the adapter as gRPC. Copy the actual HTTP/2 outbound cluster name from the Orders proxy into `protection.clusterName`. |

The Consul and Kuma profiles have chart tests. Verify the generated Envoy configuration in your cluster before routing traffic. See [mesh setup and trust boundaries](../../../../docs/operations/service-mesh.md) for provider specifics. Omit an application's `protection` only when you manage the corresponding enforcement policy separately. Injection alone does not protect a route.

## Prepare Hodor and credentials

For a **full release**, follow the [database and Secret setup](../../../../docs/operations/install-on-kubernetes.md#2-prepare-the-database). Use PostgreSQL 16+ and an existing Secret with `owner-database-url`, `server-database-url`, `worker-database-url`, `worker-platform-database-url`, `secret-keys` and, if mail is enabled, `smtp-url`. Configure HTTPS ingress and restrict `networkPolicy.ingressFrom` to trusted peers. On a new installation, bootstrap the server and tenant before adding the adapter and routing application traffic.

For an **adapter-only release**, set `extAuthz.enabled`, `extAuthz.only` and `extAuthz.hodorUrl`. Use the installation origin without a tenant path. No migration or local database is needed. Configure OPA on the existing Hodor server.

For either mode, register your resource server, application and policy in Hodor. Choose exactly one adapter credential per destination.

- **Mesh identity** uses `clientId`. Bind that client to the adapter service account's identity and allow `authz:evaluate` on the Authorization API. Require authenticated proxies to strip client-provided identity headers and set the verified identity. Review the [identity configuration](../../../../docs/operations/hodor-ext-authz.md#how-it-proves-who-it-is-to-hodor).
- **JWT-SVID** uses a `spiffe_jwt` client with `clientId` and `extAuthz.jwtSvidSecretName`. Mount an externally rotated JWT-SVID in the Secret's `svid` key. Set the tenant issuer as the audience, and bind the client's exact SPIFFE ID to a service account with the `authz:evaluate` scope. This chart mode supports one application and one replica. Every token request requires a fresh JWT-SVID.
- **Certificate signing** uses a separate service account with the `certificate_signer` role. Set `certManagerIssuer.authentication.method=spiffe_jwt` and `certManagerIssuer.authentication.jwtSvidSecretName`, or use a forwarded SPIFFE certificate.

Existing application keys and Linkerd DNS identities cannot authenticate a workload. [Migrate existing bindings](../../../../docs/operations/service-mesh.md#moving-existing-workloads-to-spiffe) before switching to these values.

Restrict access to port 9191 to authorized proxies using mesh identity policies, mTLS and NetworkPolicies. The adapter trusts the principals in a check. Tighten the example namespace selectors to the relevant pods and allow required control plane, DNS, JWKS and Hodor connections.

## Configure token and policy checks

Match `destination` exactly to Envoy's destination principal. Set `token: bearer`, the resource server's `audience`, and `requireToken: true` on each application that needs a user or client JWT. Forward the original Authorization header. The adapter checks the access token type, signing key, signature, issuer, audience, subject, expiration and optional not-before time. It rejects tokens with `cnf`. Only an absent header may fall back to workload identity when `requireToken` is false. Offline validation cannot detect individual revocations immediately. Define authorization rules in Hodor even when a JWT is valid.

For **Open Policy Agent**, add [opa.yaml](../examples/opa.yaml) as a second values file on the full release. Supply an existing Secret for OPA authentication. Use HTTPS origins without `/v1/data`, and tenant UUIDs for dedicated endpoints. The chart configures Hodor's connection. Deploy OPA separately, verify signed bundles and redact sensitive decision logs.

1. Find the package with `hodor-cli policy-agent bundle-name --tenant acme --namespace https://orders.example.com`.
2. [Draft, test and publish the decision rule](../../../../docs/guide/authorization/draft-and-test-a-policy.md). Start with `default decision := {"allow": false}`.
3. Bind the resource server through `PUT /tenants/acme/api/v1/administration/resource-servers/{id}/binding` with `{"engine":"open_policy_agent","time_limit_milliseconds":500}`. Keep fail-open actions empty. Budget time for the OPA call inside the adapter's Hodor timeout and for all calls inside the proxy timeout.

## Render, deploy and verify

Until a release includes these adapter settings, build [the adapter image](../../../../docs/operations/hodor-ext-authz.md#the-image-and-the-chart) from this checkout and publish it to your registry. Set `ADAPTER_REPOSITORY` and `ADAPTER_TAG` to the repository and immutable tag. The default chart version alone does not select your new build.

```bash
chart=deploy/install/helm/hodor
cp deploy/install/helm/examples/consul.yaml orders-values.yaml
# Edit orders-values.yaml before continuing. Use an existing namespace named hodor.
args=(-n hodor -f orders-values.yaml
  --set-string "extAuthz.image.repository=${ADAPTER_REPOSITORY:?}"
  --set-string "extAuthz.image.tag=${ADAPTER_TAG:?}")
helm lint "$chart" --strict "${args[@]}"
helm template hodor "$chart" "${args[@]}" | kubectl -n hodor apply --dry-run=server -f -
helm upgrade --install hodor "$chart" "${args[@]}" --wait --timeout 10m
kubectl -n hodor rollout status deployment/hodor-ext-authz
```

Use a distinct release name for a standalone adapter alongside another release. Adjust generated service names and control plane references accordingly. Check controller acceptance and the proxy's active listeners, routes and clusters. In staging, send these requests through the protected entry point and confirm denied requests never reach the application.

| Test | Expected result |
| --- | --- |
| Valid access token and allowed order | Application response |
| Valid token and forbidden order, or unmatched route under the protected listener | Denial |
| Missing, expired, malformed or wrong-audience token in a token-required profile | Rejection by proxy or adapter |
| Adapter, Hodor or bound OPA unavailable with fail-open disabled | No application response, even if the proxy returns a 5xx |

A healthy pod alone does not establish enforcement. For unexpected denials check the destination principal, issuer, JWKS reachability, route order, application credentials and policy binding. Restart adapter pods after rotating a key Secret, verify a successful request, then revoke the old key. Drain traffic before an uninstall or rollback that removes enforcement. For every chart setting see [values.yaml](values.yaml) and the [installation guide](../../../../docs/operations/install-on-kubernetes.md).
