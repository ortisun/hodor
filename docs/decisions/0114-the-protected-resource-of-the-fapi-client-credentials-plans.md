# Decision 0114: The FAPI plans of client credentials with tokens bound to a certificate call a resource server of the conformance stack, which introspects the token and checks its binding; Hodor gets no endpoint for the suite

Status: Accepted (requested by the project owner's coordinator). It completes Issue-147 of [Milestone 17](../product/epics.md#milestone-17-fapi-20-security-profile), the acceptance of the FAPI 2.0 Security Profile.

## Context

The FAPI 2.0 Security Profile plan of the OpenID conformance suite, in its family of client credentials, gets an access token and calls a protected resource with it, to see that the token works there, with the certificate or the DPoP proof it is bound to. The resource is not what the plan certifies: the plan certifies the authorization server, and the resource is part of the harness, named in the plan's configuration as `resourceUrl`.

A token of client credentials names no person, so UserInfo cannot be that resource. The two variants whose tokens are bound by DPoP call the [Authorization API](../architecture/contexts/authorization.md#who-may-ask)'s `evaluate`, with a question as the request's body, and pass. The two whose tokens are bound to a certificate, `fapi2-client-credentials-private-key-mtls` and `fapi2-client-credentials-mtls-mtls`, could not run: the suite sends the configured body only with a DPoP proof, and with a token bound to a certificate it posts the resource no body at all. `evaluate` refuses that with `422`, as it should, and no other resource of Hodor takes a token of client credentials. Both waited in `deploy/conformance/plans.json`.

Two ways were open:

- **An endpoint of Hodor** that answers any request that carries a valid token, with or without a body.
- **A resource server in the conformance stack**, as a resource server of a tenant's own would be, that checks the token through Hodor's introspection endpoint.

## Decision

- **The resource is a resource server of the conformance stack, `deploy/conformance/fapi-resource.mjs`**, written in Node with its standard library alone, as `ciba-approver.mjs` is. Hodor gets no endpoint for the suite.
- **It is reached at the stack's address for mutual TLS**, under the path `/fapi-resource`, through the same web server as Hodor: the web server asks for a certificate and forwards the one presented in `Client-Cert`, as RFC 9440 writes it, and nothing a client sent under that name.
- **It takes the suite's request whatever its method and body**: `GET` or `POST`, with a body or without one, which it does not read.
- **It checks the token as a resource server of a tenant does**: the token from `Authorization: Bearer`, introspected at the tenant's introspection endpoint by a client of its own, a confidential client of the application whose resource server, `Accounts`, the token is for, proving who it is with its secret. A token Hodor answers as not active, a token of another tenant or of another resource server among them, is refused.
- **It checks the binding of RFC 8705, section 3**: the token's `cnf` must hold `x5t#S256`, and it must be the SHA-256 of the certificate the web server forwarded, in base64url. A token without `cnf`, a request without a certificate, or with another certificate, is refused. Refusals are `401` with `WWW-Authenticate: Bearer error="invalid_token"`.
- **It answers `200` with a small JSON body** naming the client and the scope of the token, and every answer carries `x-fapi-interaction-id`, the client's own when it sent a UUID, a new one otherwise, as FAPI asks of a protected resource and Hodor's own resources answer ([Decision 0103](0103-what-the-fapi-plans-asked-of-hodor.md)).
- **The two variants ask for `accounts:read`**, the scope of the resource server `Accounts` of the clients' application, so that the resource's client may learn about their tokens: an application's clients introspect the tokens meant for its resource server ([introspection](../architecture/contexts/oauth.md#introspection)).
- **The certification deployment has the same service**, for the hosted suite's runs of the same two profiles, at its second name, under the same path.

## Consequences

- `fapi2-client-credentials-private-key-mtls` and `fapi2-client-credentials-mtls-mtls` run with every plan, and their two Certifications of Conformance can be submitted with the others of FAPI 2.0.
- The resource checks a token as a tenant's own resource server would: through introspection, which already answers `cnf` for this purpose, and the binding it compares itself. A run of the plans therefore tests Hodor's introspection and the `cnf` it issues, not only the token endpoint.
- The variants bound by DPoP keep `evaluate`: their requests carry a body, and the resource of the stack checks no DPoP proof.
- The service is code of the harness, tested with `node --test` against a fake introspection endpoint, and not part of what Hodor installs.

## Alternatives considered

- **An endpoint of Hodor that answers any valid token.** Rejected: it would exist only for the suite, adding surface to the product with no person or application that needs it, and every endpoint of Hodor is documented, tested and kept.
- **`evaluate` accepting a request without a body.** Rejected: a question the Authorization API cannot read must stay a refusal, and the suite's test of the resource would then pass on an answer that means nothing.
- **Leaving the two variants out.** Rejected: the epics ask for the plan for client credentials in each variant, and the certification of the FAPI 2.0 Security Profile names them.
