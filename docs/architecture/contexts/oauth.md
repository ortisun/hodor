# The OAuth context

The `oauth` context makes Hodor an OAuth 2.x authorization server and an OpenID Provider. It owns the applications a tenant registers, the clients through which they ask for tokens, the resource servers those tokens are for, and, in later issues, the codes, grants, tokens and consents of [Milestone 3](../../product/epics.md#milestone-3-applications-ask-hodor-who-someone-is).

It does not sign anyone in. When a request needs a person, it hands the request to the `authentication` context and takes the session that comes back. The two contexts do not depend on each other: the HTTP layer joins them ([crates.md](../crates.md)).

This page specifies what Issue-53 builds: applications, clients and resource servers, and the rules they keep; what Issue-55 builds: the authorization endpoint, grants and authorization codes; what Issue-56 builds: the token endpoint, client authentication and access tokens; what Issue-59 builds: the OpenID Provider; what Issue-60 builds: logout initiated by the relying party; what Issue-62 builds: [consent](#consent); what Issue-93 builds: [clients that act as a workload](#clients-that-act-as-a-workload); what Issue-106 builds: [a JWT-SVID as a client's proof](#checking-a-jwt-svid); what Issue-107 builds: [an identity forwarded by a proxy](#an-identity-forwarded-by-a-proxy) as a client's proof; what Issue-95 builds: [token exchange](#token-exchange); what Issue-100 builds: [back-channel logout](#back-channel-logout); what Issue-98 builds: [pairwise subject identifiers](#pairwise-subject-identifiers); and what Issue-99 builds: [claim mappers](#claim-mappers); what Issue-120 builds: [request objects](#request-objects); what Issue-121 builds: [pushed authorization requests](#pushed-authorization-requests); what Issue-122 builds: [request objects at a client's address](#request-objects-at-a-clients-address); and what Issue-125 builds: the parameters of a request that were still ignored, `id_token_hint`, `display` and `prompt=create`, a client's [defaults for a sign-in](#defaults-for-a-sign-in), the access token in a form body at [UserInfo](#userinfo); and what Issue-132 builds: [the settings of client registration](#client-registration) and initial access tokens; what Issue-139 builds: [front-channel logout](#front-channel-logout); what Issue-127 builds: [response types and modes](#response-types-and-modes) and [the ID token through the browser](#the-id-token-through-the-browser); and what Issue-133 builds: [the registration endpoint](#the-registration-endpoint), where a client registers itself; and what Issue-148 builds: [signed answers](#signed-answers) of the authorization endpoint; and what Issue-149 builds: [signed introspection answers](#signed-introspection-answers); and what Issue-150 builds: [FAPI 2.0 Message Signing](#fapi-20-message-signing); and what Issue-154 builds: [client-initiated backchannel authentication](#client-initiated-backchannel-authentication) in poll mode; and what Issue-156 builds: its [ping and push modes](#ping-and-push); what Issue-196 builds: [the JWT bearer grant](#the-jwt-bearer-grant); and what Issue-197 builds: [rich authorization requests](#rich-authorization-requests). The other endpoints and tokens are added by Issue-57 and Issue-58, under the headings at the end of this page.

## Applications

An application is what a tenant's administrator registers: a web site, a mobile application, a service. It is the unit people recognize. It groups the clients that ask for tokens on its behalf, and it may expose one resource server.

| Field | Meaning |
|---|---|
| Identifier | An `ApplicationId` |
| Name | Shown to people, for example on the consent page. 1 to 100 characters, without control characters; spaces at either end are removed |
| First party | Whether the application belongs to whoever runs the tenant. A person is not asked for [consent](#consent) for a first-party application |
| Status | `enabled` or `disabled`. The clients of a disabled application get no tokens |

A tenant has at most 100 applications.

## Clients

A client is what talks to Hodor's endpoints. Its identifier is the `client_id` of OAuth.

| Field | Meaning |
|---|---|
| Identifier | A `ClientId`. Written as a UUID, it is the `client_id` the client sends. It is not a secret |
| Application | The application it belongs to. It never changes |
| Name | For administrators. Same rule as an application's name |
| Type | `confidential`: it runs where it can keep a secret, such as a server. `public`: it runs where it cannot, such as a browser or a mobile application. Chosen when the client is created and never changed |
| Authentication method | How it proves who it is at the token endpoint: `client_secret_basic`, `client_secret_post`, `private_key_jwt`, `spiffe_jwt`, `tls_client_auth`, `spiffe_x509`, `linkerd_identity` or `none` |
| Grants | What it may ask for: `authorization_code`, `refresh_token`, `client_credentials`, `urn:ietf:params:oauth:grant-type:token-exchange` for [token exchange](#token-exchange), `urn:openid:params:grant-type:ciba` for [client-initiated backchannel authentication](#client-initiated-backchannel-authentication), `urn:ietf:params:oauth:grant-type:device_code` for [the device authorization grant](#the-device-authorization-grant), and `urn:ietf:params:oauth:grant-type:jwt-bearer` for [the JWT bearer grant](#the-jwt-bearer-grant) |
| Response types | What the authorization endpoint may answer it with, its `response_types` of OpenID Connect Registration: `code`, `id_token`, `code id_token` and `none`, and for a marked client `token`, `id_token token`, `code token` and `code id_token token`. `code` unless chosen. See [response types of a client](#response-types-of-a-client) |
| Access tokens through the browser | Optional: the mark an administrator sets for the client to register the types that return an access token, with the scopes that token may carry beyond those of OpenID Connect, who set it and when. Unmarked unless chosen. See [the mark for access tokens through the browser](#the-mark-for-access-tokens-through-the-browser) |
| Exchange rules | For a client with the token exchange grant: which tokens it may exchange for which audience. At most 20 |
| Redirect addresses | Where the authorization endpoint may send a person back to. At most 10 |
| Post-logout redirect addresses | Where [logout](#logout-initiated-by-the-relying-party) may send a person back to. At most 10 |
| Back-channel logout address | Optional: where Hodor sends a [logout token](#back-channel-logout) when a session the client signed a person in with ends, its `backchannel_logout_uri` of OpenID Connect Back-Channel Logout. See [the back-channel logout address](#the-back-channel-logout-address) |
| Back-channel logout session required | Whether the client needs `sid` in its logout tokens, its `backchannel_logout_session_required`. `false` unless chosen. Hodor puts `sid` in every logout token, so this only records what the client relies on |
| Front-channel logout address | Optional: the address Hodor's [signed-out page](#the-signed-out-page) loads in an invisible frame when a session the client signed a person in with ends in the person's browser, its `frontchannel_logout_uri` of OpenID Connect Front-Channel Logout. See [the front-channel logout address](#the-front-channel-logout-address) |
| Front-channel logout session required | Whether the client needs `iss` and `sid` in the address of its frame, its `frontchannel_logout_session_required`. `false` unless chosen. Hodor puts both in the address of every frame, so this only records what the client relies on |
| Allowed origins | The origins a program running in a browser calls the token endpoint, the revocation endpoint and UserInfo from, its `allowed_origins`: each a scheme, a host and a port. At most 10, none unless chosen. See [allowed origins](#allowed-origins) |
| Scopes | The scopes it may ask for. At most 50 |
| PKCE | Whether it must send a code challenge. Always for a public client; on by default for a confidential one |
| ID token algorithm | How its [ID tokens](#the-id-token) are signed, its `id_token_signed_response_alg` of OpenID Connect Registration: `ES256` unless changed, or `RS256`, `PS256` or `EdDSA`. See [which algorithm](#the-id-token) |
| UserInfo algorithm | How its [UserInfo answers](#signed-userinfo-answers) are signed, its `userinfo_signed_response_alg` of OpenID Connect Registration: none unless chosen, and UserInfo answers it in JSON; or one of `ES256`, `RS256`, `PS256` and `EdDSA`, and UserInfo answers it with a JSON Web Token signed with that algorithm |
| Authorization response algorithm | How the authorization endpoint's [signed answers](#signed-answers) to it are signed, its `authorization_signed_response_alg` of JWT Secured Authorization Response Mode: `ES256` unless changed, or `RS256`, `PS256` or `EdDSA`. Used only for a request that asks for one of the modes of JARM |
| Introspection algorithm | How its [signed introspection answers](#signed-introspection-answers) are signed, its `introspection_signed_response_alg` of RFC 9701: `ES256` unless changed, or `RS256`, `PS256` or `EdDSA`. Used only when the client asks the introspection endpoint for a signed answer |
| Request object algorithm | How it signs its [request objects](#request-objects), its `request_object_signing_alg` of OpenID Connect Registration: none chosen unless changed, which accepts `ES256`, `RS256`, `PS256` and unsigned request objects ([Decision 0091](../../decisions/0091-registered-keys-without-a-kid-and-request-object-addresses-with-a-hash.md)); one of the three, which accepts only it; or `none`, which accepts only unsigned request objects |
| Encrypted ID tokens | The algorithms its [ID tokens](#the-id-token) are encrypted to it with, its `id_token_encrypted_response_alg` and `id_token_encrypted_response_enc` of OpenID Connect Registration: none unless chosen, and its ID tokens are only signed. See [encrypted answers](#encrypted-answers) |
| Encrypted UserInfo answers | The algorithms its [UserInfo answers](#userinfo) are encrypted to it with, its `userinfo_encrypted_response_alg` and `userinfo_encrypted_response_enc`: none unless chosen. See [encrypted answers](#encrypted-answers) |
| Encrypted authorization answers | The algorithms the authorization endpoint's [signed answers](#signed-answers) to it are encrypted with, its `authorization_encrypted_response_alg` and `authorization_encrypted_response_enc` of JWT Secured Authorization Response Mode: none unless chosen, and those answers are only signed. See [encrypted answers](#encrypted-answers) |
| Encrypted introspection answers | The algorithms its [signed introspection answers](#signed-introspection-answers) are encrypted to it with, its `introspection_encrypted_response_alg` and `introspection_encrypted_response_enc` of RFC 9701: none unless chosen, and those answers are only signed. See [encrypted answers](#encrypted-answers) |
| Request object encryption | The algorithms it encrypts its [request objects](#encrypted-request-objects) to the tenant with, its `request_object_encryption_alg` and `request_object_encryption_enc`: none unless chosen, and it may send them encrypted or not. See [encrypted request objects](#encrypted-request-objects) |
| Request object addresses | Where the client keeps [request objects](#request-objects) that Hodor may fetch, its `request_uris` of OpenID Connect Registration. At most 10. See [request object addresses](#request-object-addresses) |
| Backchannel token delivery mode | For a client with the backchannel authentication grant: how it gets its tokens, its `backchannel_token_delivery_mode`, `poll`, `ping` or `push`. See [which clients](#which-clients) |
| Backchannel client notification endpoint | For a client of the ping or push mode only, and required for it: where Hodor tells it that a request was answered, or sends it its tokens, its `backchannel_client_notification_endpoint`. See [the notification endpoint](#the-notification-endpoint) |
| Backchannel authentication request signing algorithm | Optional, for a client with the backchannel authentication grant: the algorithm every one of its [backchannel requests](#signed-requests) is signed with, its `backchannel_authentication_request_signing_alg`, `ES256`, `RS256` or `PS256`; none unless chosen |
| Pushed requests required | Whether every request of the client must be [pushed](#pushed-authorization-requests) to Hodor first, its `require_pushed_authorization_requests` of RFC 9126: `false` unless chosen. A tenant may require it of every client ([requiring pushed requests](#requiring-pushed-requests)) |
| Subject type | How it knows a person, its `subject_type` of OpenID Connect Registration: `public`, the person's user identifier, unless changed, or `pairwise`, an identifier of its sector alone. See [pairwise subject identifiers](#pairwise-subject-identifiers) |
| Sector identifier address | Optional, for a pairwise client: an address that lists its redirect addresses and whose host is its sector, its `sector_identifier_uri`. See [the sector identifier address](#the-sector-identifier-address) |
| Default max age | Optional: the `max_age`, in seconds, of a request of the client that names none, its `default_max_age` of OpenID Connect Registration. See [defaults for a sign-in](#defaults-for-a-sign-in) |
| Default assurance levels | The `acr_values` of a request of the client that names none, its `default_acr_values`. Empty unless chosen |
| Requires the time of the sign-in | Whether the client needs `auth_time` in its ID tokens, its `require_auth_time`. `false` unless chosen. Every ID token carries `auth_time`, so this only records what the client relies on |
| Token policy | How long its tokens live |
| Principal | Optional: the [service account or agent](identity.md#service-accounts-and-agents) the client acts as. See [clients that act as a workload](#clients-that-act-as-a-workload) |
| SPIFFE identifier | For a client using `spiffe_jwt` or `spiffe_x509`, and for one using `tls_client_auth` without a Linkerd identity: the one SPIFFE identifier of the workload whose JWT-SVIDs or forwarded certificates prove who the client is, its `spiffe_id` of the draft. See [the SPIFFE identifier of a client](#the-spiffe-identifier-of-a-client) |
| Linkerd identity | For a client using `linkerd_identity`, and for one using `tls_client_auth` without a SPIFFE identifier: the workload's Linkerd identity, such as `web.shop.serviceaccount.identity.linkerd.cluster.local`. See [an identity forwarded by a proxy](#an-identity-forwarded-by-a-proxy) |
| Certificate-bound access tokens | Whether its access tokens are bound to the certificate its requests come with, its `tls_client_certificate_bound_access_tokens` of RFC 8705. `false` unless chosen. See [certificate-bound access tokens](#certificate-bound-access-tokens) |
| DPoP-bound access tokens | Whether every token request of the client must come with a DPoP proof, so that its access tokens are always bound to its key, its `dpop_bound_access_tokens` of RFC 9449. `false` unless chosen. See [DPoP](#dpop) |
| Security profile | The profile the client is held to, `fapi2_security` for the FAPI 2.0 Security Profile, `fapi2_message_signing` for FAPI 2.0 Message Signing, `fapi1_advanced` for FAPI 1.0 Advanced, `fapi_ciba` for FAPI-CIBA, or none. None unless chosen. See [security profiles](#security-profiles) |
| Application type | Its `application_type` of OpenID Connect Registration, `web` or `native`, or none, as for every client an administrator makes. A `web` client's redirect addresses are all HTTPS. Set by [the registration endpoint](#the-registration-endpoint) |
| Addresses a person is shown | Its `client_uri`, `logo_uri`, `policy_uri` and `tos_uri` of OpenID Connect Registration: its home page, its logo, its privacy policy and its terms of service, each optional. See [addresses a person is shown](#addresses-a-person-is-shown). Set by the registration endpoint |
| Login initiation address | Its `initiate_login_uri` of OpenID Connect Registration: where a sign-in at the client can be started by someone else, such as the account page. Optional. See [the login initiation address](#the-login-initiation-address). Set by the registration endpoint |
| Registered | Whether the client registered itself at [the registration endpoint](#the-registration-endpoint). Set when it is made and never changed. A registered client is never first party, whatever its application says |
| Registration access token | For a registered client: the hash of the token that [manages its registration](#managing-a-registration), replaced at every change. Never shown, and never set by an administrator |
| Secrets | Its secrets, kept only as hashes. Only with `client_secret_basic` or `client_secret_post` |
| Keys | Its public keys, kept by Hodor: for `private_key_jwt`, and for [encrypted answers](#encrypted-answers). Only for a confidential client, and never with a key set address |
| Key set address | Optional, for a confidential client: the address where the client publishes its keys itself, its `jwks_uri` of OpenID Connect Registration, in place of keys kept by Hodor. See [keys at the client's address](#keys-at-the-clients-address) |
| Status | `enabled` or `disabled`. A disabled client gets no tokens |

An application has at most 20 clients.

### What a client may be

Every change to a client is checked against all of these at once; a change that breaks one changes nothing.

- **A public client has no secret and cannot be given one.** Its authentication method is `none`, it has no keys and no key set address, and so no [encrypted answers](#encrypted-answers), and it always uses PKCE.
- **A confidential client proves who it is.** Its method is `client_secret_basic`, `client_secret_post`, `private_key_jwt`, `spiffe_jwt`, `tls_client_auth`, `self_signed_tls_client_auth`, `spiffe_x509` or `linkerd_identity`, never `none`.
- **`client_credentials` is for confidential clients only**, since that grant is the client acting as itself.
- **`refresh_token` comes with `authorization_code`, the backchannel authentication grant or the device authorization grant.** A refresh token is only ever issued with tokens from a code, from an approved [backchannel authentication request](#client-initiated-backchannel-authentication) or from an approved [device request](#the-device-authorization-grant), each of which names a person.
- **The device authorization grant, `urn:ietf:params:oauth:grant-type:device_code`, is for public and confidential clients without a principal** ([which clients may poll](#which-clients-may-poll)). A client that registers itself never has it ([Decision 0128](../../decisions/0128-the-device-authorization-grant.md)).
- **The JWT bearer grant, `urn:ietf:params:oauth:grant-type:jwt-bearer`, is for confidential clients without a principal only**, and never comes with `refresh_token` ([which clients may present an assertion](#which-clients-may-present-an-assertion)). Refused with `oauth.client_grants_invalid`. A client that registers itself never has it ([Decision 0133](../../decisions/0133-the-jwt-bearer-grant.md)).
- **The backchannel authentication grant, `urn:openid:params:grant-type:ciba`, is for confidential clients without a principal only.** Such a client has a backchannel token delivery mode, `poll`, `ping` or `push`, a notification endpoint with `ping` or `push` and only then, and may have a backchannel authentication request signing algorithm, `ES256`, `RS256` or `PS256`; a client without the grant has none of them. A client whose access tokens are bound to its certificate or to DPoP may not have `push`. Refused with `oauth.client_backchannel_authentication_invalid` ([which clients](#which-clients)), and a notification endpoint that may not be called as [the notification endpoint](#the-notification-endpoint) says.
- **A client with `authorization_code` has at least one redirect address, and one without it has none.**
- **A client with `authorization_code` has at least one response type, and one without it has none.** The grant is what lets a client send people to the authorization endpoint, whatever it is answered with there ([response types of a client](#response-types-of-a-client)).
- **Only a marked client has a type that returns an access token; only a client with `authorization_code` is marked, and never one whose access tokens are bound to its certificate** ([the mark for access tokens through the browser](#the-mark-for-access-tokens-through-the-browser)).
- **Only a client with `authorization_code` has post-logout redirect addresses**, since only it gets ID tokens and signs people in. It may have none.
- **Only a client with `authorization_code` has a back-channel logout address**, for the same reason. It may have none. Back-channel logout session required is `true` only for a client with an address.
- **Only a client with `authorization_code` has a front-channel logout address**, for the same reason, and its scheme, host and port are those of one of the client's redirect addresses. It may have none. Front-channel logout session required is `true` only for a client with an address.
- **Only a client with `authorization_code` has request object addresses**, since only it sends authorization requests. It may have none.
- **Only a client with `authorization_code` may be pairwise**, since only it signs people in; a client of client credentials alone, and so one with a principal, is public. **A pairwise client has a sector**: a sector identifier address, or redirect addresses that all name one host. **Only a pairwise client has a sector identifier address.**
- **Only a client with `authorization_code` has a default max age, default assurance levels, or requires the time of the sign-in**, since only it signs people in.
- **A client has at least one grant.**
- **A client with a principal has the `client_credentials` grant**, and may have the token exchange grant besides; no other, so never the backchannel authentication grant, the device authorization grant or the JWT bearer grant. It is the workload's credential.
- **The token exchange grant needs a principal, which must be an agent, and at least one exchange rule; exchange rules need the grant.** Only an agent acts on a person's behalf ([Decision 0031](../../decisions/0031-workloads-are-users.md)). Each rule is a pair of audiences, the one a subject token must hold and the one the new token is for, each at most 255 printable characters, each pair once.
- **A client using `spiffe_jwt` has a principal and a SPIFFE identifier** ([Decision 0055](../../decisions/0055-spiffe-jwt-client-authentication.md)), **and so does one using `spiffe_x509`; one using `linkerd_identity` has a principal and a Linkerd identity; one using `tls_client_auth` either a principal and exactly one of the two, or a [subject value](#the-certificate-of-a-client-of-mutual-tls) and neither** ([Decision 0056](../../decisions/0056-forwarded-client-identity.md), [Decision 0087](../../decisions/0087-certificates-of-clients-that-are-not-workloads.md)). A client of any other method has none of them; a subject value on one is refused with `oauth.client_certificate_subject_invalid`. Its principal must be a service account. Refused with `oauth.client_spiffe_id_invalid`, or `oauth.client_linkerd_identity_invalid` for a Linkerd identity that does not read or does not fit the method.
- **A client using `linkerd_identity` does not ask for certificate-bound access tokens**: Linkerd forwards no certificate to bind them to ([Decision 0057](../../decisions/0057-certificate-bound-access-tokens.md)). Any other client may, a public one included. Refused with `oauth.client_certificate_bound_access_tokens_invalid`.
- **A client has its keys in one place**: keys kept by Hodor, or a key set address, never both, as RFC 7591 and OpenID Connect Registration say of `jwks` and `jwks_uri`. A client with keys is refused an address with `oauth.client_jwks_uri_with_keys` until its keys are removed, and a client with an address is refused a key with `oauth.client_keys_at_address`.
- **A client using `private_key_jwt`, `self_signed_tls_client_auth` or `tls_client_auth` may have keys of any use; a confidential client of another method only keys for encryption**, whose `use` is `enc`, refused otherwise with `oauth.client_key_not_allowed`; at its key set address only such keys are read ([keys](#keys)). The keys of a client of `tls_client_auth` check what it signs and never prove who it is ([Decision 0103](../../decisions/0103-what-the-fapi-plans-asked-of-hodor.md)).
- **A client that asks for encrypted answers has a key to encrypt them to**: a key kept by Hodor that fits each algorithm it chose, or a key set address, refused otherwise with `oauth.client_encryption_key_required`. **It names an algorithm with each `_enc`**, refused otherwise with `oauth.client_encryption_invalid` ([encrypted answers](#encrypted-answers)).
- **A `web` client's redirect addresses are all HTTPS**, as OpenID Connect Registration asks of a web client: plain HTTP to a loopback address and private-use schemes are for a `native` one. Refused with `oauth.client_application_type_invalid`. A client with no application type, as every client an administrator makes, is held only to the rules of redirect addresses.
- **Switching the authentication method drops what the old one used.** A client that moves away from a secret method loses its secrets, and one that moves away from both `private_key_jwt` and `self_signed_tls_client_auth` loses its keys but those whose `use` is `enc`; the administration interface drops its key set address too, unless the client asks for encrypted answers, and its subject value when it moves away from `tls_client_auth`. A client is given its identity in the change that moves it to a method that takes one, and the administration interface drops an identity the new method does not take.

### Response types of a client

Issue-127. A client registers the response types the [authorization endpoint](#response-types-and-modes) may answer it with ([Decision 0046](../../decisions/0046-responses-through-the-browser.md)):

| Response type | What comes back through the browser |
|---|---|
| `code` | An authorization code, redeemed at the token endpoint |
| `id_token` | An ID token, and nothing to redeem: no access token is issued at all |
| `code id_token` | A code and an ID token that names it |
| `none` | Nothing but `state` and `iss`: the person signed in and agreed, and the client asked for no more |
| `token` | An [access token](#the-access-token-through-the-browser), and nothing to redeem. Only for a marked client |
| `id_token token` | An ID token and an access token. Only for a marked client |
| `code token` | A code and an access token. Only for a marked client |
| `code id_token token` | A code, an ID token and an access token. Only for a marked client |

- **Written as OAuth writes it**: the words of a type separated by one space, in any order; `id_token code` is `code id_token`. Each type is kept once, in the order of the table, whatever order it was given in.
- **`code` unless chosen.** A client made without response types, and every client made before they existed, has `code` alone.
- **Only a client with `authorization_code` has response types.** That grant is what lets a client send people to the authorization endpoint, whatever comes back: OpenID Connect Registration names `implicit` among the grants of a client of `id_token`, but no request to the token endpoint uses it, so Hodor does not keep it as a grant ([Decision 0072](../../decisions/0072-the-state-hash-and-the-response-types-of-a-client.md)). A change that takes `authorization_code` away from a client drops its response types, and one that gives the grant to a client that has none gives it `code`, unless the change names them.
- **A type that returns an access token is only for a marked client** (Issue-128): `token`, `id_token token`, `code token` and `code id_token token` on a client without [the mark](#the-mark-for-access-tokens-through-the-browser) are refused with `oauth.client_response_types_invalid`, as is any value not in the table.

### The mark for access tokens through the browser

Issue-128. An access token in the fragment, or in the form of `form_post`, can leak through the browser's history, the client's logs and any other script of its page, and cannot be bound to the client ([RFC 9700, section 2.1.2](https://www.rfc-editor.org/rfc/rfc9700#section-2.1.2)). Hodor issues one only to a client an administrator marked for it ([Decision 0046](../../decisions/0046-responses-through-the-browser.md), [Decision 0083](../../decisions/0083-the-mark-for-access-tokens-through-the-browser.md)):

- **The mark is a setting of the client**, `browser_access_tokens`: the scopes the access token through the browser may carry besides `openid`, `profile`, `email`, `address` and `phone`, which it may always carry; at most 50, each written as a scope is, kept once each in the order given, never `offline_access`, which asks for a refresh token, and never issued through the browser. A mark with no scope lets the token carry the scopes of OpenID Connect alone.
- **It is recorded with who set it and when**: the administrator who called the administration interface, or Hodor itself for the command-line tool. A change that keeps the same scopes keeps that record; one that changes them records the new administrator and the time.
- **Only a client with `authorization_code` is marked**, since only it has response types, **and never a client whose access tokens are [bound to its certificate](#certificate-bound-access-tokens) or [to its key](#dpop)**: the authorization endpoint sees the person's browser, not the client's certificate or a proof of its key, and could not bind the token. All three, and a scope that breaks its rule, are refused with `oauth.client_browser_access_tokens_invalid`.
- **Removing the mark drops the types that return an access token**, and leaves `code` when nothing else remains, unless the change names the response types; a change that takes `authorization_code` away drops the mark with the response types, unless it names it.
- **It is a finding of the [security posture](../../api/admin-api.md#the-security-posture)** for as long as it stands.
- **Never for a client that registers itself**: a registration policy never allows a type that returns an access token, and a registration never carries the mark ([the registration policy](#the-registration-policy)). An administrator may mark a registered client afterwards, as any client.
- **Never for a client held to a [security profile](#security-profiles).** A marked client cannot be held to a profile, and a client held to one cannot be marked: either change is refused with `oauth.client_security_profile_unkept`.

Setting the mark, changing its scopes and removing it are each recorded as an event of their own, beside `oauth.client_changed` ([events](#events)).

### Redirect addresses

A redirect address is where a person's browser is sent with a code. Sending a code to the wrong place hands it to whoever is there, so the rules are strict:

- **Compared by exact equality only.** The address an authorization request names must be, character for character, one that is registered. No prefix, no pattern, no normalization, not even the port of a loopback address. [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) recommends this.
- **HTTPS**, with a host, without a name and password, a fragment or a `*`.
- **Plain HTTP only to a loopback address written as an address**, `127.0.0.1` or `[::1]`, for an application on the person's own machine ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252#section-7.3)). The name `localhost` is not accepted, since it can resolve elsewhere.
- **A private-use scheme only for a public client**, written as a reversed domain name that has a dot in it, such as `com.example.app:/callback` ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252#section-7.1)).
- At most 2000 characters, all of them printable ASCII without spaces.

An address is kept exactly as it was given.

**Post-logout redirect addresses** follow the same rules, checked the same way, and are a list of their own: an address where a person may be sent with a code is not, for that reason, one where they may be sent after signing out, and the reverse.

### Addresses a person is shown

Issue-133. A client may name four addresses of its own that a person is shown: `client_uri`, its home page; `logo_uri`, an image of its logo; `policy_uri`, its privacy policy; and `tos_uri`, its terms of service. The [consent page](#what-the-page-shows) shows them for a registered client. Hodor never calls them: the person's browser loads the logo, and follows the others when the person chooses to.

- **Each is one absolute HTTPS address**, with a host, without a name and password or a fragment, at most 2000 characters, all of them printable ASCII without spaces. A port, a path and a query are allowed. It is kept exactly as it was given. Otherwise `oauth.client_display_uri_invalid`, whose detail names the member.
- Each is optional, and none is checked by the guarded outbound client, since Hodor never calls it.

### The login initiation address

Issue-134. A client may name its `initiate_login_uri` ([OpenID Connect Core, section 4](https://openid.net/specs/openid-connect-core-1_0.html#ThirdPartyInitiatedLogin)): an address of its own where it starts a sign-in at Hodor when someone else asks it to, which OpenID Connect calls a login initiated by a third party. The account page uses it ([the account page](../hosted-pages.md#asking-for-consent)): beside a client the person agreed to, it links to the address with `iss`, the tenant's issuer, added to its query, and the client then sends the person to the authorization endpoint as for any sign-in ([Decision 0084](../../decisions/0084-managing-a-registration.md)).

- **One absolute HTTPS address**, with a host, without a name and password or a fragment, at most 2000 characters, all of them printable ASCII without spaces, as [the addresses a person is shown](#addresses-a-person-is-shown) are. A port, a path and a query are allowed. It is kept exactly as it was given. Otherwise `oauth.client_initiate_login_uri_invalid`, which the registration endpoint answers `invalid_client_metadata`.
- **Within the policy's hosts** when a registration names it, as every address of a registration is.
- **Never called by Hodor**, and so not checked by the guarded outbound client: the person's browser follows the link, when the person chooses to.
- The link carries `iss` alone: no `login_hint`, so the client learns nothing of the person before they sign in, and no `target_link_uri`.

### The back-channel logout address

Issue-100. The back-channel logout address is not where a browser goes: Hodor's worker calls it, server to server, with a [logout token](#the-logout-token). An address that leads inside the network Hodor runs in would let a tenant's administrator make Hodor call it, so the address is checked as a [webhook endpoint](webhooks.md#endpoints) is:

- **One absolute HTTPS address**, with a host, without a name and password or a fragment, at most 2000 characters, all of them printable ASCII without spaces. A port, a path and a query are allowed ([Back-Channel Logout, section 2.2](https://openid.net/specs/openid-connect-backchannel-1_0.html#BCRegistration)). It is kept exactly as it was given.
- **Checked when it is set**, through the `DestinationCheck` port, which the guarded outbound client implements with the rules of [outbound HTTP](../../security/outbound-http.md): HTTPS only, and every address the name resolves to now must be public. An address that may not be called is refused with `oauth.client_backchannel_logout_uri_forbidden`, one that is not HTTPS or cannot be read with `oauth.client_backchannel_logout_uri_invalid`, a name that resolves to nothing with `oauth.client_backchannel_logout_uri_unresolvable`. The message never repeats what the name resolved to.
- **Only a new or changed address is checked.** Changing a client's other settings does not check its address again, so a name that resolves elsewhere since does not stop an administrator from changing the client's name.
- **Checked again at every delivery**, by the guarded client, on the resolution it connects with: a name can lead elsewhere later. An attempt to an address that may not be called fails like one the client did not answer.
- **The addresses of the development exception** (`HODOR_OUTBOUND_DEVELOPMENT_HOSTS`) are accepted over plain HTTP, when set and when called, as the guarded client accepts them. Nowhere real has any.

### The front-channel logout address

Issue-139. The front-channel logout address is never called by Hodor: the person's browser loads it, in a frame of Hodor's [signed-out page](#the-signed-out-page), as it follows a redirect address. So it is checked as a [redirect address](#redirect-addresses) is, not as an address Hodor calls:

- **One absolute HTTPS address**, with a host, without a name and password, a fragment, a `*` or a backslash, at most 2000 characters, all of them printable ASCII without spaces. **Plain HTTP only to a loopback address** written as an address, `127.0.0.1` or `[::1]`, for an application on the person's own machine. A private-use scheme is refused: a frame loads only web addresses. A port, a path and a query are allowed ([Front-Channel Logout, section 2](https://openid.net/specs/openid-connect-frontchannel-1_0.html#RPLogout)). It is kept exactly as it was given.
- **Its scheme, host and port are those of one of the client's redirect addresses**, as the specification requires: the frame goes only to a site the client already receives codes at, so a client cannot make Hodor's page load someone else's site. A host is compared without regard to case, and a port left out is the scheme's own, 443 or 80.
- **Checked at every change of the client**, against the redirect addresses the change leaves it with: a change that takes away the last redirect address of the address's site is refused like an address of another site.
- Refused with `oauth.client_frontchannel_logout_uri_invalid`, whose detail says which rule the address broke. The message never repeats the address.
- **Nothing resolves or calls it** on Hodor's side, so `DestinationCheck` plays no part and the development exception of outbound HTTP does not apply.

### Allowed origins

Issue-160 ([Decision 0106](../../decisions/0106-the-origins-of-a-client.md)). An application that runs in a browser, a single-page application, is served from an origin of its own, and the browser lets its script read Hodor's answers only when they name that origin. A client lists the origins it calls from; [calls from a browser on another origin](#calls-from-a-browser-on-another-origin) says what Hodor answers them.

- **An origin is a scheme, a host and a port, and nothing else**: `https://` and a host, with a port or without one. No path, not even `/`, no query, no fragment, no name and password, and no `*`: a pattern would let in every host made under a domain.
- **Plain HTTP only to a loopback address written as an address**, `127.0.0.1` or `[::1]`, as for a [redirect address](#redirect-addresses). The name `localhost` is not accepted.
- **A host is a name** of letters, digits, hyphens and dots, **or an address in brackets**. A name outside ASCII is written in its ASCII form, as a browser sends it.
- **Kept as a browser writes it**: the scheme and the host in lower case, the port left out when it is the scheme's own, 443 or 80. `HTTPS://App.Example.com:443` is kept as `https://app.example.com`. A repeat, once written that way, is removed.
- **At most 10**, at most 2000 characters each, for any client: Hodor cannot see where a client runs.
- Refused with `oauth.client_allowed_origin_invalid`, whose detail says which rule the origin broke, when the client is saved.

Nothing calls an origin, so nothing resolves it, and the guarded outbound client plays no part.

### Request object addresses

Issue-122. A client may keep its request object at an address of its own and send only that address as `request_uri` ([OpenID Connect Core, section 6.2](https://openid.net/specs/openid-connect-core-1_0.html#RequestUriParameter)); Hodor then fetches it, as [request objects at a client's address](#request-objects-at-a-clients-address) says. Hodor fetches an address only when it starts with one the client registered, its `request_uris` of OpenID Connect Registration, so these are checked as a [back-channel logout address](#the-back-channel-logout-address) is:

- **At most 10, each an absolute HTTPS address**, with a host and a path, at least `/`, without a name and password or a fragment, at most 2000 characters, all of them printable ASCII without spaces, kept exactly as it was given and once. The path is required so that every address that starts with it names the same host and port: `https://client.example.com` would let `https://client.example.com.example.net/` through. A query is allowed. Otherwise `oauth.client_request_uri_invalid`, which is also the answer for addresses on a client without `authorization_code`.
- **A fragment is refused**: it names one version of the content, which belongs to the reference a client sends, not to the place it keeps its objects. A client that registers itself may send one, and the address is kept without it ([Decision 0091](../../decisions/0091-registered-keys-without-a-kid-and-request-object-addresses-with-a-hash.md)).
- **Checked when it is set**, through the `DestinationCheck` port, with the rules of [outbound HTTP](../../security/outbound-http.md): an address that may not be called is refused with `oauth.client_request_uri_forbidden`, a name that resolves to nothing with `oauth.client_request_uri_unresolvable`. Only an address that is new to the client is checked, as for a back-channel logout address. The message never repeats the address or what it resolved to.
- **Checked again at every fetch**, by the guarded client, on the resolution it connects with.
- **The development exception** (`HODOR_OUTBOUND_DEVELOPMENT_HOSTS`) is accepted over plain HTTP, as the guarded client accepts it. Nowhere real has any.

### Scopes a client may ask for

A scope is written as OAuth writes it: 1 to 128 characters, printable ASCII without spaces, double quotes or backslashes. The list is kept in the order given, without repeats. Whether a resource server or OpenID Connect defines it is checked when it is asked for (Issue-55 and Issue-59), not here.

### Secrets

A secret is what a confidential client using `client_secret_basic` or `client_secret_post` proves who it is with.

- **It is made by Hodor**: `hodor_cs_` followed by 64 hexadecimal characters, from 32 random bytes of the operating system. The beginning lets tools that look for leaked secrets recognize one.
- **It is shown once**, when it is made, and stored nowhere. Hodor keeps its SHA-256 hash ([Decision 0004](../../decisions/0004-token-formats.md)): with 256 bits of randomness there is nothing to guess, so a slow hash would add nothing.
- **Every secret expires**, after 1 to 730 days; 365 unless the administrator chooses.
- **Rotation keeps the newest previous secret for a while.** Making a new secret keeps the one made just before it working for 0 to 30 days more, so that the client can be changed over without stopping. Every older secret stops at once. A client therefore has at most two secrets that work.
- **A secret can be revoked**, and it stops at once.
- A client gets its first secret when it is created with a secret method.

A presented secret is checked by computing its hash and comparing it, in constant time, with each secret of the client that has not expired. A value that does not have the shape of a secret matches nothing and nothing is computed for it.

### Keys

A client using `private_key_jwt` proves who it is by signing an assertion with its own private key ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523)), a client using `self_signed_tls_client_auth` by presenting a certificate of one of its keys ([the certificate of a client of mutual TLS](#the-certificate-of-a-client-of-mutual-tls)), and any confidential client may receive answers encrypted to a public key of its own ([encrypted answers](#encrypted-answers)). Hodor keeps the public key as a JSON Web Key:

- `kid` is required, 1 to 128 printable characters, unique among the client's keys;
- `kty` is `EC` with `crv` `P-256` or `P-384`, `RSA` with a modulus of at least 2048 bits, or `OKP` with `crv` `Ed25519`;
- `use`, if present, is `sig` or `enc`. A key of `use` `sig` only checks signatures, a key of `use` `enc` only receives encrypted answers, and a key without `use` does both. A key of `use` `enc` is `RSA` or `EC` on `P-256`;
- `alg`, if present, fits the key and its use: `ES256`, `ES384`, `RS256`, `PS256` or `EdDSA` for a signature; `RSA-OAEP` or `RSA-OAEP-256` for an RSA key, and `ECDH-ES`, `ECDH-ES+A128KW` or `ECDH-ES+A256KW` for a key on P-256, for encryption;
- **no private part**: a key with `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth` or `k` is refused, so that a private key pasted by mistake is never kept;
- at most 5 keys per client.

How an assertion is checked against these keys is in [checking a client assertion](#checking-a-client-assertion). A client using `tls_client_auth` proves who it is with a certificate of the tenant's authorities, never with a key, and keeps keys of any use only to check what it signs: its [request objects](#request-objects), pushed or not, and its [signed backchannel authentication requests](#signed-requests), which FAPI 1.0 Advanced and FAPI 2.0 Message Signing require of a client of mutual TLS too; an assertion signed with one of them is `invalid_client` ([Decision 0103](../../decisions/0103-what-the-fapi-plans-asked-of-hodor.md)). A client that uses none of these three methods may have keys only of `use` `enc`, which check nothing ([Decision 0096](../../decisions/0096-json-web-encryption-as-built.md)).

### Keys at the client's address

Issue-136. A client using `private_key_jwt`, or `self_signed_tls_client_auth` since Issue-146, or `tls_client_auth` since Issue-153, or any confidential client that asks for [encrypted answers](#encrypted-answers), may publish its keys itself, at an address of its own, instead of having an administrator give them to Hodor one by one: its `jwks_uri` of OpenID Connect Registration, an HTTPS address that answers a JSON Web Key Set ([RFC 7517, section 5](https://www.rfc-editor.org/rfc/rfc7517#section-5)). The client then rotates its keys without asking anyone: it adds the new key at its address, signs with it, and removes the old one. Any such client may have one, whether an administrator made it or it registered itself at [the registration endpoint](#the-registration-endpoint). How long Hodor keeps what it fetched is [Decision 0079](../../decisions/0079-keys-at-a-client-s-address-kept-in-memory.md).

**The address** is checked as a [back-channel logout address](#the-back-channel-logout-address) is:

- **Its form**: one absolute HTTPS address, with a host, without a name and password or a fragment, at most 2000 characters, all of them printable ASCII without spaces, kept exactly as it was given. Otherwise `oauth.client_jwks_uri_invalid`, which is also the answer for an address on a public client.
- **Its destination, when it is set**, through the `DestinationCheck` port: an address that may not be called is refused with `oauth.client_jwks_uri_forbidden`, a name that resolves to nothing with `oauth.client_jwks_uri_unresolvable`. Only a new or changed address is checked. Nothing is fetched when the client is saved: a client may publish its keys after it is made.
- **The development exception** (`HODOR_OUTBOUND_DEVELOPMENT_HOSTS`) is accepted over plain HTTP, when it is set and when it is called, as the guarded client accepts it. Nowhere real has any.

**The fetch.** Hodor fetches the address when it needs the client's keys: to check a [client assertion](#checking-a-client-assertion), a [certificate of one of the client's keys](#a-certificate-of-the-tenants-authorities-or-of-the-clients-keys) or a signed [request object](#request-objects), given by value, pushed, or [fetched at one of the client's request object addresses](#request-objects-at-a-clients-address), at every endpoint that checks one, and to [encrypt an answer](#encrypted-answers) to it. The request object is fetched first, then the keys.

- **Through the guarded outbound client**, with `GET` and `accept: application/jwk-set+json, application/json`, under the rules of [outbound HTTP](../../security/outbound-http.md): every address the name resolves to must be public, checked again on the resolution the client connects with. **No redirect is followed**: a status other than 200 to 299 is a failed fetch, a redirect included.
- **5 seconds at most, 64 kibibytes at most.** No answer in time, a longer answer, or an answer that is not a JSON object with a list `keys` is a failed fetch.
- **The keys read** are the first 20 of the list that are public keys as [keys](#keys) describes them, each checked as an administrator's key is: a key with `use` other than `sig` or `enc`, a key of a kind Hodor does not accept, and a key with a private part are skipped, and a key with a private part is never kept. For a client that uses neither `private_key_jwt` nor `self_signed_tls_client_auth`, only keys of `use` `enc` are read. A key without a `kid` is kept too, and signs only what names no `kid`. A set in which no key is usable is a set of no keys, not a failed fetch.
- **Kept for one hour at most**, in the memory of the server that fetched it, for the tenant, the client and the address together. A set older than an hour is never used: the next request that needs it fetches it again. So **a key removed from the address stops being accepted within the hour**.
- **Fetched again for a key Hodor does not have**: when an assertion or a request object names a `kid` none of the kept keys has, or names none while none fits its algorithm, the address is fetched again before the signature is checked, and the new set replaces the kept one. **At most one fetch a minute per client**, whatever caused it: a burst of unknown `kid` values causes one fetch, and every other request of that minute is checked against the kept set. A fetch that is started is counted before it answers, so requests that arrive meanwhile do not fetch again.
- **A failed fetch** changes nothing kept: a set younger than an hour is still used until its hour ends, and a client without one has no keys until a fetch succeeds. The request is refused as one signed by a key the client does not have, with `invalid_client` at the token endpoint and `invalid_request_object` for a request object.
- **The keys are never stored**, and never shown: the administration interface shows the address, not what it answered.

A client's address and the set fetched from it belong to the client of one tenant: the set is kept for the tenant and the client together, and a client's address is read from the client of the tenant the request is for. Changing the address takes effect at once on every server, since each reads the client at every request and keeps a set only for the address it was fetched from. **To stop a key at once**, without waiting for the hour, change the client's address, or disable the client.

### Encrypted answers

Issue-152. A client may ask for its ID tokens, its UserInfo answers, the authorization endpoint's [signed answers](#signed-answers) and its [signed introspection answers](#signed-introspection-answers) to be encrypted to a public key of its own, besides being signed ([OpenID Connect Core, section 10.2](https://openid.net/specs/openid-connect-core-1_0.html#Encryption), [JARM, section 2.2](https://openid.net/specs/oauth-v2-jarm.html#name-signing-and-encryption), [RFC 9701, section 5](https://www.rfc-editor.org/rfc/rfc9701#section-5)), so that whatever carries them, a browser or a proxy that ends TLS, cannot read the person's claims. How Hodor encrypts is [JSON Web Encryption](keys.md#json-web-encryption) in the keys context; why it is built so is [Decision 0048](../../decisions/0048-encryption.md) and [Decision 0096](../../decisions/0096-json-web-encryption-as-built.md).

**What a client chooses**, through the administration interface, the command-line tool or [the registration endpoint](#the-registration-endpoint), each a pair of OpenID Connect Registration, of JWT Secured Authorization Response Mode for the authorization answers, or of RFC 9701 for the introspection answers:

| Member | Values | Unless given |
|---|---|---|
| `id_token_encrypted_response_alg`, `userinfo_encrypted_response_alg`, `authorization_encrypted_response_alg`, `introspection_encrypted_response_alg` | The key management algorithm: `RSA-OAEP`, `RSA-OAEP-256`, `ECDH-ES`, `ECDH-ES+A128KW` or `ECDH-ES+A256KW` | None: not encrypted |
| `id_token_encrypted_response_enc`, `userinfo_encrypted_response_enc`, `authorization_encrypted_response_enc`, `introspection_encrypted_response_enc` | The content encryption: `A128CBC-HS256`, `A256CBC-HS512`, `A128GCM` or `A256GCM` | `A128CBC-HS256` when the algorithm is given, as OpenID Connect Registration, JARM and RFC 9701 say; none otherwise |

Any other name, `RSA1_5` and `dir` among them, is refused with `oauth.client_encryption_invalid`, whose detail names the member, and so is an `_enc` given without its `_alg`.

**The key an answer is encrypted to** is one of the client's own: its [keys](#keys) kept by Hodor, or those [at its address](#keys-at-the-clients-address), fetched as for a signature but never fetched again for a `kid`, since an answer names none the client sent. It is the first, in the order kept or published, that:

- is `RSA` for `RSA-OAEP` and `RSA-OAEP-256`, or `EC` on `P-256` for the three agreements;
- has `use` `enc`, or no `use`; a key that says `enc` comes before one that says nothing;
- has the algorithm chosen as its `alg`, when it has one.

A client whose kept keys hold no such key, and that has no key set address, cannot be saved asking for the algorithm: `oauth.client_encryption_key_required`. When the address answers no such key, the answer is not given: the token endpoint answers `server_error`, the authorization endpoint `server_error` at the client's redirect address for an ID token and its own page for a signed answer, and UserInfo and the introspection endpoint `500`. **An answer the client asked to be encrypted is never given unencrypted.**

**What is encrypted.** The answer is signed first, then encrypted, as OpenID Connect asks: an encrypted ID token holds the signed ID token, and its header says `cty` `JWT`. A UserInfo answer is encrypted whether or not the client chose a [UserInfo algorithm](#signed-userinfo-answers): with one, the encrypted answer holds the signed one and says `cty` `JWT`; without, it holds the claims of the signed answer, `iss` and `aud` among them, as JSON. A signed answer of the authorization endpoint, and a signed introspection answer, is encrypted as it is, its header saying `cty` `JWT`, as JARM and RFC 9701 say: signed, then encrypted. The header names the client's key by its `kid` when it has one, and is written by [the layer](keys.md#json-web-encryption): `alg`, `enc`, `kid`, `cty`, `epk`.

| Where | What changes |
|---|---|
| The token endpoint | `id_token` is the encrypted ID token, for every grant that answers one |
| The authorization endpoint | The ID token of `id_token` and `code id_token`, and of the types of [a marked client](#the-mark-for-access-tokens-through-the-browser), is the encrypted ID token; `c_hash`, `at_hash` and `s_hash` are in the signed token inside |
| UserInfo | The answer is the encrypted one, with `Content-Type: application/jwt` |
| The authorization endpoint, in a mode of JARM | `response` is the encrypted [signed answer](#signed-answers), an error included; an ID token inside it is encrypted too when the client chose `id_token_encrypted_response_alg` |
| The introspection endpoint, to a caller that asks for a JSON Web Token | The answer is the encrypted [signed introspection answer](#signed-introspection-answers), still `application/token-introspection+jwt`, encrypted to the caller's own key; a JSON answer and an error stay JSON |

A [logout token](#the-logout-token) is never encrypted: OpenID Connect Back-Channel Logout names no member for it.

### Token policy

| Setting | Allowed | Default |
|---|---|---|
| Access token lifetime | 1 minute to 1 hour | 5 minutes ([Decision 0004](../../decisions/0004-token-formats.md)) |
| ID token lifetime | 1 minute to 1 hour | 5 minutes |
| Refresh token lifetime | 1 hour to 365 days; the most a refresh token family can live | 30 days |
| Refresh token idle time | 1 hour up to the refresh token lifetime; how long a refresh token lasts unused | 7 days |
| Consent lifetime | 1 to 730 days; how long a person's [consent](#consent) to the client lasts before they are asked again | 365 days |

### Defaults for a sign-in

Issue-125. Three settings of OpenID Connect Registration ([section 2](https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata)) say what a client wants of every sign-in, so that it need not repeat it in each request:

| Setting | Rule | What it does |
|---|---|---|
| Default max age | A whole number of seconds from 0 to 31 536 000, as `max_age` at the authorization endpoint, or none. Otherwise `oauth.client_default_max_age_invalid` | A request of the client without `max_age` is checked as if it had this one: only the methods proven within it count, and an older session is [stepped up](#assurance-and-step-up). A request that names `max_age` keeps its own, larger or smaller |
| Default assurance levels | At most 10 names, each 1 to 128 printable characters without spaces, kept in the order given without repeats, at most 255 characters once joined by spaces, as `acr_values`. Otherwise `oauth.client_default_acr_values_invalid` | A request of the client without `acr_values` is checked as if it had these, joined by spaces: the weakest of the tenant's levels among them is what the person must reach. Names that are not levels of the tenant are ignored, as in a request; they are not checked against the tenant's levels when they are set, since a tenant may rename its levels later |
| Requires the time of the sign-in | `true` or `false` | Nothing more: every ID token already carries `auth_time` |

Each is refused on a client without `authorization_code`, with its own code; `oauth.client_require_auth_time_invalid` for the last.

### Clients that act as a workload

A confidential client of the client credentials grant may be bound to one **principal**: a [service account or an agent](identity.md#service-accounts-and-agents) of the tenant ([Decision 0031](../../decisions/0031-workloads-are-users.md)). The client is then the workload's credential: it proves who it is with its secret or its key, as any client does, or, for a service account's client, with the workload's JWT-SVID ([the SPIFFE identifier of a client](#the-spiffe-identifier-of-a-client)), and what it gets is about the workload.

- **Its access tokens are the workload's.** `sub` is the principal's identifier, and `principal_kind` says its kind, `service_account` or `agent`. `client_id` is still the client. The roles assigned to the principal are the ones a resource server finds when it asks [the Authorization API](authorization.md#the-authorization-api) about the token's `sub`, as a subject of kind `user`.
- **It gets tokens only while the workload may act**: while the principal is a service account or an agent of the tenant that is Active. Otherwise the token endpoint answers `invalid_client`, as for a disabled client.
- **Its tokens stay in force only while the workload may act.** [The register of access tokens](#the-register-of-access-tokens) keeps the principal in each record and asks again whenever the token is checked; disabling or deleting the workload also revokes its tokens ([the identity context](identity.md#its-lifecycle)).
- **Several clients may be bound to one workload**, for example one per place it runs, so that each has its own secret. Replacing a client keeps the workload's roles, which are the workload's and not the client's.
- **Changing or removing a client's principal** leaves the tokens already issued as they are: each names the principal it was issued for, and is in force while that one may act.
- **A client without a principal is answered as before**: its tokens are about itself and carry no `principal_kind`.

How a resource server that reads tokens by itself tells the subjects apart:

| The token | Its subject |
|---|---|
| Carries `principal_kind` | A workload of that kind, named by `sub` |
| `sub` is the same as `client_id` | The client, acting for itself |
| Otherwise | A person, named by `sub` |

The OAuth context keeps the principal as a user identifier and does not know what it is; whether it may act is asked of the `PersonStanding` port of [the token endpoint](#token-endpoint-and-client-authentication). The administration interface and the command-line tool check, through the identity context, that a principal is a service account or an agent of the tenant that is not deleted, and refuse anything else with `oauth.client_principal_invalid`.

### The SPIFFE identifier of a client

Issue-106. A client of a service account may prove who it is with a JWT-SVID, the token its service mesh or SPIRE gives the workload ([Decision 0029](../../decisions/0029-hodor-in-a-service-mesh.md#a-workload-proves-who-it-is-in-one-of-three-ways)), instead of a secret or a key of its own. It is then bound to the one SPIFFE identifier that names the workload, and uses the method `spiffe_jwt` ([Decision 0055](../../decisions/0055-spiffe-jwt-client-authentication.md)).

- **One identifier, written exactly** as the SPIFFE identifier specification writes it: `spiffe://`, the trust domain's name by [the rule of the keys context](keys.md#what-a-trust-domain-is), and a path of one or more segments, each `/` followed by 1 or more letters, digits, `.`, `-` and `_`, never `.` or `..` alone; no `/` at the end, no query, no fragment, no percent-encoding, at most 2048 characters. For example `spiffe://cluster.local/ns/payroll/sa/nightly-export`. It is compared byte for byte. **A prefix match is not accepted**: `*` is not a character of a path, so an identifier ending in `/*`, which the draft allows, is refused. Otherwise `oauth.client_spiffe_id_invalid`.
- **Always with `spiffe_jwt` and `spiffe_x509`, possibly with `tls_client_auth`, and with no other method** (Issue-107 added the last two); and only for a client with a principal. The administration interface checks that the principal is a service account of the tenant, `oauth.client_principal_invalid` otherwise: an agent proves who it is with its own credentials.
- **One service account per identifier in the tenant.** Several clients of one tenant may be bound to the same identifier only if they all act as the same service account, so that an identifier names one workload; a client of another principal is refused with `oauth.client_spiffe_id_taken` ([Decision 0058](../../decisions/0058-hodor-ext-authz.md#an-identity-binds-the-clients-of-one-service-account)). That lets one workload, such as [`hodor-ext-authz`](../../operations/hodor-ext-authz.md), hold a client in each of several applications with its one identity; each client is still named by its `client_id` when it proves who it is. Issue-106 kept an identifier to one client; Issue-110 widened it. Two tenants may each bind the same identifier: each trusts a trust domain of that name of its own, which the other never reads.
- **The trust domain is found when the client proves who it is**, in the client's tenant, by the name in the identifier. Binding a client does not need the tenant to trust that trust domain yet. Until it does, or while the trust domain is checked by the mesh and has no bundle, every JWT-SVID of the client is refused.
- **Changing the identifier** takes effect from the next request: a JWT-SVID of the former identifier is refused from then on. Tokens already issued stay in force, as for a change of principal.

How the JWT-SVID is checked is in [checking a JWT-SVID](#checking-a-jwt-svid), and a certificate a proxy forwards in [an identity forwarded by a proxy](#an-identity-forwarded-by-a-proxy).

**A Linkerd identity** (Issue-107) binds a client using `linkerd_identity`, or `tls_client_auth` without a SPIFFE identifier, by the same rules: one identity, written exactly, with a service account as principal, held by the clients of one service account only in the tenant (`oauth.client_linkerd_identity_taken`), its trust domain found when the client proves who it is. It is a DNS name in lowercase, at most 253 characters, of labels of letters, digits and `-`, holding `.serviceaccount.identity.` followed by the namespace of Linkerd's control plane and the trust domain, as Linkerd names a workload: `<service account>.<namespace>.serviceaccount.identity.<control plane namespace>.<trust domain>`. Its trust domain is what follows the control plane's namespace. Anything else is refused with `oauth.client_linkerd_identity_invalid`.

### Security profiles

Issues 145, 150, 151 and 157. A client may be held to a security profile: a set of rules from a specification of the OpenID Foundation that the client keeps, checked when the client is saved and again at every request ([Decision 0052](../../decisions/0052-security-profiles.md), [Decision 0092](../../decisions/0092-the-fapi-2-0-security-profile-as-built-first.md)). Four profiles are built: **`fapi2_security`**, the [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html), whose rules follow; **`fapi2_message_signing`**, [FAPI 2.0 Message Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html) (Issue-150, [Decision 0098](../../decisions/0098-the-fapi-2-0-message-signing-profile.md)), which holds a client to every rule of the first and [more](#fapi-20-message-signing); **`fapi1_advanced`**, [FAPI 1.0 Advanced](#fapi-10-advanced), whose rules are below them ([Decision 0099](../../decisions/0099-fapi-1-0-advanced-as-a-profile-of-a-client.md)); and **`fapi_ciba`**, [FAPI-CIBA](#fapi-ciba), the profile of backchannel authentication ([Decision 0104](../../decisions/0104-fapi-ciba-as-a-profile-of-a-client.md)). A client is held to no profile unless an administrator chooses one, and a client that registers itself never is.

**When the client is saved.** A client held to `fapi2_security` or `fapi2_message_signing` keeps every rule below. A client that would break one, when it is made or changed, is refused with `oauth.client_security_profile_unkept`, and the detail names the rule. The rules are checked against the client as it would be after the change, so a change that takes away what the profile needs is refused as well.

| Rule | What the client must be |
|---|---|
| Confidential | Not a public client |
| How it proves who it is | `private_key_jwt`, `tls_client_auth`, with a SPIFFE identifier, a Linkerd identity or a [subject value](#the-certificate-of-a-client-of-mutual-tls), or `self_signed_tls_client_auth`. Never a secret, and never `spiffe_jwt`, `spiffe_x509` or `linkerd_identity` |
| Push | Never the `push` mode of backchannel authentication, which sends tokens to an address. Checked before the grants, so that it holds for every profile, FAPI-CIBA among them ([Decision 0101](../../decisions/0101-ping-and-push-notifications-from-the-worker.md#which-clients-may-push)) |
| Grants | Only `authorization_code`, `refresh_token` and `client_credentials`: never token exchange, and never the backchannel authentication grant, which belongs to [FAPI-CIBA](#fapi-ciba), a profile of its own ([which clients](#which-clients)) |
| Response types | `code` only |
| PKCE | `require_pkce`, with the `authorization_code` grant |
| Pushed requests | `require_pushed_authorization_requests`, with the `authorization_code` grant |
| Bound tokens | `dpop_bound_access_tokens` or `tls_client_certificate_bound_access_tokens`, or both |
| Hodor's signatures for it | `id_token_signed_response_alg`, `authorization_signed_response_alg`, `introspection_signed_response_alg`, and `userinfo_signed_response_alg` when set, are `PS256`, `ES256` or `EdDSA` |
| Its request objects | `request_object_signing_alg`, when set, is `PS256` or `ES256` |
| Access tokens through the browser | Not [marked for them](#the-mark-for-access-tokens-through-the-browser) |

**At every request.** The same rules are checked again against the client as it is stored, wherever the client is used: at the authorization endpoint, once its redirect address is trusted, and wherever it proves who it is, at the token, pushed request, backchannel authentication, revocation and introspection endpoints. A client that does not keep them, because it was saved under an older rule or changed in storage, is refused with `unauthorized_client`, and Hodor's logs name the rule. Besides:

| What the request does | Answer |
|---|---|
| A request to the authorization endpoint that was not pushed | `invalid_request` at the redirect address, as for every client that [requires pushed requests](#requiring-pushed-requests) |
| A pushed request | Lives the tenant's [life of a pushed request](tenant.md#pushed-authorization-request-policy), but at most 599 seconds: the profile asks for less than 600. `expires_in` says so |
| A client assertion whose `aud` is not the issuer as a single string: the token endpoint's address, the endpoint's own address, or a list, even one holding only the issuer | `invalid_client` ([checking a client assertion](#checking-a-client-assertion)) |
| A client assertion signed with `RS256` | `invalid_client` |
| A request object signed with `RS256`, even when the client named no algorithm | `invalid_request_object` |
| A token request without the client's binding, a DPoP proof or its certificate | `invalid_request` or `invalid_client`, as for every client that asks for bound tokens ([DPoP](#dpop), [certificate-bound access tokens](#certificate-bound-access-tokens)) |

PKCE with `S256`, `code` and `iss` in every authorization response, and codes of 60 seconds, hold for every client already.

**No open registration beside a profile.** A tenant that holds a client of any security profile takes no open registration ([Decision 0102](../../decisions/0102-finishing-dpop-security-profiles-and-encryption.md#open-registration-stops-while-a-tenant-holds-a-client-of-a-profile)), since anyone could otherwise make a client beside it. A client is not made or changed to be held to a profile while the tenant's [registration](#the-settings-of-a-tenant) is on and allows `open`: it is refused with `oauth.client_security_profile_unkept`, the detail naming the rule *open registration*. The registration settings refuse `open` the other way round, and the registration endpoint refuses an open registration while the tenant holds such a client ([the ways a registration is allowed](#the-ways-a-registration-is-allowed)).

**Signed answers.** Each profile names the algorithms a [signed answer](#signed-answers) to its client may be signed with (Issue-148, [Decision 0093](../../decisions/0093-signed-authorization-responses.md)): `PS256`, `ES256` and `EdDSA` for `fapi2_security` and `fapi2_message_signing`, as for everything else Hodor signs for such a client ([Decision 0098](../../decisions/0098-the-fapi-2-0-message-signing-profile.md)); `PS256` and `ES256` alone for `fapi1_advanced` and `fapi_ciba`. It is checked when the client is saved, as the rule *Hodor's signatures for it*, at every request with the other rules, and again when the answer is signed: an answer the client's profile does not accept is never sent.

**Refresh tokens are not rotated.** A family started by a code of a client held to the profile is bound to the client's certificate when the client asks for certificate-bound tokens, and never to its DPoP key: the client is confidential, and its refresh tokens are bound by its authentication, as every confidential client's are ([RFC 9449, section 5](https://www.rfc-editor.org/rfc/rfc9449#section-5); [Decision 0098](../../decisions/0098-the-fapi-2-0-message-signing-profile.md) amends [Decision 0092](../../decisions/0092-the-fapi-2-0-security-profile-as-built-first.md) here). While the client is held to the profile, a refresh answers with the same refresh token that was presented and the family stays at its generation ([refresh tokens](#refresh-tokens)). Every other check of a refresh still applies: without the certificate the answer is `invalid_grant` and nothing is revoked, a refresh with a proof of another DPoP key gets an access token bound to that key, and a token presented by another client revokes the family.

**DPoP nonces** are not asked per client: a tenant that wants them turns them on for the tenant, and every client of the tenant is held to them ([DPoP](#dpop)).

#### FAPI 2.0 Message Signing

Issue-150, [Decision 0098](../../decisions/0098-the-fapi-2-0-message-signing-profile.md). A client held to `fapi2_message_signing` keeps every rule above, when it is saved and at every request, with the same answers; a breach names the rule as the Security Profile's, since that is the rule broken. No rule of its settings is added, so a client can be moved between the two profiles without changing anything else. What Message Signing asks more is of each request: its requests can be attributed to it, since every one is signed by one of its keys, for this issuer, within the hour.

**A pushed request is a signed [request object](#request-objects).** At the [pushed request endpoint](#pushed-authorization-requests), besides every check made for any client:

| What the request does | Answer |
|---|---|
| It has no `request`: the parameters are in the form, not inside a request object | `invalid_request` |
| Its request object is unsigned, `alg` `none`, even when the client named no algorithm | `invalid_request_object` |
| Its request object has no `aud`, or an `aud` that is neither the issuer nor a list holding it | `invalid_request_object` |
| Its request object has no `exp`, or no `nbf` | `invalid_request_object` |
| Its `exp` is more than 60 minutes after its `nbf` | `invalid_request_object` |
| Its `nbf` is more than 60 minutes before now | `invalid_request_object` |

The 60 minutes are exact: the 60 seconds allowed for clocks widen only the checks that `exp` has passed and that `nbf` has come. A list holding the issuer is accepted as the object's `aud`, as the specification writes it; the issuer alone as a string is the rule of a [client assertion](#checking-a-client-assertion), not of a request object. These are the checks [FAPI 1.0 Advanced](#fapi-10-advanced) makes of every request, made by the same code with the same answers, the first `this client's security profile asks for a signed request object`. They are made wherever a request object is, but no other arrives from such a client: a request that was not pushed is refused, as for the Security Profile.

**JARM when the client asks.** A client of the profile asks for a [signed answer](#signed-answers) with `response_mode`, `query.jwt`, `fragment.jwt`, `form_post.jwt` or `jwt`, as any client does, and gets it signed with its authorization response algorithm, `PS256`, `ES256` or `EdDSA`. A plain mode is still answered plainly: the specification asks the server to support JARM, not every client to use it.

**Signed introspection answers** ([RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)) are part of Message Signing, and every client gets one when it asks with `Accept: application/token-introspection+jwt` ([signed introspection answers](#signed-introspection-answers), Issue-149). A client held to the profile has them signed with its `introspection_signed_response_alg`, which must be `PS256`, `ES256` or `EdDSA`, as for the Security Profile: the rule *Hodor's signatures for it*, checked when the client is saved and at every request. Whether an answer is signed stays the caller's to ask, as [Decision 0094](../../decisions/0094-signed-introspection-answers.md) decided for every client.

**Not yet.** HTTP message signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)) are made and checked between a client and a resource server; Hodor's own resource servers, UserInfo among them, do neither.

#### FAPI 1.0 Advanced

Issue-151. A client held to **`fapi1_advanced`** keeps the rules of [FAPI 1.0 Advanced](https://openid.net/specs/openid-financial-api-part-2-1_0.html), in its final version, and those of its baseline it keeps, as [Decision 0099](../../decisions/0099-fapi-1-0-advanced-as-a-profile-of-a-client.md) builds them. Most of them are rules of each request rather than of the client.

**When the client is saved.** A client that would break one of these rules is refused with `oauth.client_security_profile_unkept`, and the detail names the rule:

| Rule | What the client must be |
|---|---|
| Confidential | Not a public client |
| How it proves who it is | `private_key_jwt`, `tls_client_auth` or `self_signed_tls_client_auth`, as for `fapi2_security` |
| Push | Never the `push` mode of backchannel authentication, as for `fapi2_security` |
| Grants | Only `authorization_code`, `refresh_token` and `client_credentials`: never token exchange, and never the backchannel authentication grant, which belongs to [FAPI-CIBA](#fapi-ciba) ([which clients](#which-clients)) |
| Response types | `code id_token`, `code`, or both. `code` is answered only in a mode of [JARM](#signed-answers), which each request names |
| Bound tokens | `tls_client_certificate_bound_access_tokens`, whatever the way it proves who it is: the access tokens of a client of `private_key_jwt` are bound to the certificate its requests come with, as those of a client of mutual TLS are ([certificate-bound access tokens](#certificate-bound-access-tokens)). `dpop_bound_access_tokens` may be set beside it, and a token then needs both |
| Hodor's signatures for it | `id_token_signed_response_alg`, `authorization_signed_response_alg`, `introspection_signed_response_alg`, and `userinfo_signed_response_alg` when set, are `PS256` or `ES256`: never `RS256`, and never `EdDSA` |
| Its request objects | `request_object_signing_alg`, when set, is `PS256` or `ES256` |
| Access tokens through the browser | Not [marked for them](#the-mark-for-access-tokens-through-the-browser) |

Neither `require_pkce` nor `require_pushed_authorization_requests` is a rule of the profile: a pushed request must carry a code challenge, and a request need not be pushed.

**At every request.** The rules above are checked again against the client as it is stored, wherever it is used, and a client that does not keep them is refused with `unauthorized_client`, as for `fapi2_security`. Besides, the authorization endpoint and the [pushed request endpoint](#pushed-authorization-requests) check each request:

| What the request does | Answer |
|---|---|
| It holds no [request object](#request-objects): its parameters are given by value, or pushed, without `request` | `invalid_request`, `this client's security profile asks for a signed request object` |
| Its request object is unsigned, `alg` `none`, even when the client named no algorithm | `invalid_request_object` |
| Its request object is signed with an algorithm other than `PS256` and `ES256`, `RS256` among them | `invalid_request_object` |
| Its request object has no `exp`, no `nbf`, no `aud` or no `scope` (`scope` since [Decision 0103](../../decisions/0103-what-the-fapi-plans-asked-of-hodor.md)); `aud` must still hold the tenant's issuer, as for every request object | `invalid_request_object` |
| Its request object's `exp` is more than 60 minutes after its `nbf`, or its `nbf` more than 60 minutes before now. The minute allowed for clocks does not widen either bound | `invalid_request_object` |
| It asks for `code` in a mode that is not one of JARM: `query`, `fragment`, `form_post`, or none named | `invalid_request`, at the pushed request endpoint as at the authorization endpoint ([Decision 0103](../../decisions/0103-what-the-fapi-plans-asked-of-hodor.md)) |
| It was pushed without a code challenge | `invalid_request` |
| It asks for `openid` without `nonce` | `invalid_request` |
| It does not ask for `openid`, and has no `state` | `invalid_request` |

The first is checked once the redirect address is trusted, before anything else of the request; the next four with the [request object's checks](#request-objects), at their places; the last four, in their order, once every other check of the request has passed. At the authorization endpoint each answer goes to the redirect address, as every check's does; at the pushed request endpoint it is answered as JSON with status `400`. A request object fetched from [the client's address](#request-objects-at-a-clients-address) is a request object by value. A [pushed request](#using-the-reference) is checked when it is pushed, and its reference is the request when the browser brings it.

The ID token of `code id_token` through the browser carries `c_hash` of the code and `s_hash` of `state` ([the ID token through the browser](#the-id-token-through-the-browser)); a signed answer of JARM carries the code and `state` inside its signature ([signed answers](#signed-answers)).

**As for every client.** What the profile does not ask for is what every client gets:

- **Pushing is not required.** The client may send its request by value or push it, unless its own `require_pushed_authorization_requests` or its tenant's [policy](tenant.md#pushed-authorization-request-policy) says otherwise. [Discovery](#discovery)'s `require_pushed_authorization_requests` is the tenant's alone, so a tenant whose clients of the profile send requests by value says `false`.
- **A pushed request lives the tenant's life**, not the 599 seconds of `fapi2_security`.
- **A client assertion** names in `aud` the issuer, the token endpoint, the endpoint it is sent to, or one of those at [the address for mutual TLS](#the-endpoints-for-mutual-tls), as a string or in a list ([checking a client assertion](#checking-a-client-assertion)). It is signed with `PS256` or `ES256`, `RS256` being refused with `invalid_client`.
- **Refresh tokens are rotated** as for every confidential client, and the family is not bound to the certificate: each access token is bound to the certificate of the request that got it.

#### FAPI-CIBA

Issue-157. A client held to **`fapi_ciba`** keeps the rules of [FAPI-CIBA](https://openid.net/specs/openid-financial-api-ciba-ID1.html), in its first implementer's draft, which the conformance suite's `fapi-ciba-id1-test-plan` tests, as [Decision 0104](../../decisions/0104-fapi-ciba-as-a-profile-of-a-client.md) builds them. It is the profile of [client-initiated backchannel authentication](#client-initiated-backchannel-authentication): the client asks for a person's sign-in without a browser, and nothing of it reaches the authorization endpoint.

**When the client is saved.** A client that would break one of these rules is refused with `oauth.client_security_profile_unkept`, and the detail names the rule:

| Rule | What the client must be |
|---|---|
| Confidential | Not a public client |
| How it proves who it is | `private_key_jwt`, `tls_client_auth` or `self_signed_tls_client_auth`, as for the other profiles |
| Push | Never the `push` mode of backchannel authentication, as for every profile: its modes are `poll` and `ping` |
| Grants | The backchannel authentication grant, `urn:openid:params:grant-type:ciba`, and besides it only `refresh_token`: never `authorization_code`, `client_credentials` or token exchange. With no code grant it has no response type and no redirect address |
| Signed requests | `backchannel_authentication_request_signing_alg` is `PS256` or `ES256`: named, so that every [request of the client is signed](#signed-requests) with it |
| Bound tokens | `tls_client_certificate_bound_access_tokens`, whatever the way it proves who it is, as for `fapi1_advanced`. `dpop_bound_access_tokens` may be set beside it, and a token then needs both |
| Hodor's signatures for it | `id_token_signed_response_alg`, `authorization_signed_response_alg`, `introspection_signed_response_alg`, and `userinfo_signed_response_alg` when set, are `PS256` or `ES256` |

**At every request.** The rules above are checked again against the client as it is stored, wherever it proves who it is, and a client that does not keep them is refused with `unauthorized_client`, as for every profile. Besides, the [backchannel authentication endpoint](#the-backchannel-authentication-endpoint) checks each request, every refusal `invalid_request`, as for every signed request there:

| What the request does | Checked |
|---|---|
| It is not signed: its parameters are in the form, without `request`. A client whose stored settings no longer name an algorithm breaks the profile and is refused before, with `unauthorized_client`; the endpoint still requires the signature of a client of a profile whatever its settings say | With the signed request, step 4 of [the checks](#the-backchannel-authentication-endpoint) |
| Its signed request is signed with an algorithm other than `PS256` and `ES256`, `RS256` among them | With the signed request's algorithm |
| Its signed request's `exp` is more than 60 minutes after its `nbf`, or its `nbf` more than 60 minutes before now. The minute allowed for clocks does not widen either bound | With the signed request's claims, once `exp`, `iat` and `nbf` are read |

Every other check of a signed request is the one every client gets: `iss` the client, `aud` holding the issuer, `exp`, `iat`, `nbf` and `jti` required, `jti` remembered until `exp`, so a request is accepted once.

**As for every client.** What the profile does not ask for is what every client of backchannel authentication gets:

- **`binding_message` is not required.** FAPI-CIBA asks for one only when the request has no unique authorization context, and Hodor gives each request one: the account page and the authentication device service each show and answer one request alone, with the client's name, its scopes, its binding message when it has one and when it expires ([approving and denying](#approving-and-denying)).
- **Its tokens are bound to its certificate** at the token endpoint, as for every client that asks for it: a poll that comes without the certificate is refused with `invalid_request` before the request is touched, and the client polls again with it ([certificate-bound access tokens](#certificate-bound-access-tokens)).
- **A client assertion** names in `aud` the issuer, the token endpoint, the endpoint it is sent to, the backchannel authentication endpoint among them, or one of those at [the address for mutual TLS](#the-endpoints-for-mutual-tls), as a string or in a list. It is signed with `PS256` or `ES256`, `RS256` being refused with `invalid_client`.
- **Refresh tokens are rotated** as for every confidential client, and the family is not bound to the certificate: each access token is bound to the certificate of the request that got it.
- **`acr`** is in the ID token when the approving sign-in reached a level of the tenant, as for every backchannel request ([polling the token endpoint](#polling-the-token-endpoint)).
- **Discovery** stays the tenant's: it names the three modes and the three algorithms of signed requests for every client of the tenant.

### The certificate of a client of mutual TLS

Issue-146. A client that is not a workload, such as a company's server, may prove who it is with a certificate of its own over mutual TLS, as [RFC 8705, section 2](https://www.rfc-editor.org/rfc/rfc8705#section-2) writes it, with the choices of [Decision 0087](../../decisions/0087-certificates-of-clients-that-are-not-workloads.md). The web server in front of Hodor asks for the certificate, at [the endpoints for mutual TLS](#the-endpoints-for-mutual-tls) when the operator gives a second address, and forwards it as [the caller's identity from a proxy](../../api/api-spec.md#the-callers-identity-from-a-proxy) says. There are two methods:

- **`tls_client_auth` with a subject value.** The certificate was issued by one of the tenant's [authorities for client certificates](#authorities-for-client-certificates), and holds the one value the client registered, in exactly one of the five members of RFC 8705, section 2.1.2. A client of `tls_client_auth` has either such a member or a workload's identity ([the SPIFFE identifier of a client](#the-spiffe-identifier-of-a-client)), never both and never neither.
- **`self_signed_tls_client_auth`.** The certificate holds the public key of one of the client's [keys](#keys), those Hodor keeps or those [at its address](#keys-at-the-clients-address). The client has no subject member and no workload's identity.

| Member | Its value | What it matches in the certificate |
|---|---|---|
| `tls_client_auth_subject_dn` | A distinguished name as [RFC 4514](https://www.rfc-editor.org/rfc/rfc4514) writes it, such as `CN=billing,O=Example Corp,C=GB`, at most 1024 characters. Each attribute's type is one of `CN`, `L`, `ST`, `O`, `OU`, `C`, `STREET`, `DC`, `UID`, `SERIALNUMBER` and `emailAddress`, in any case, or a dotted object identifier; each value is at least one character once its escapes are read | The subject: the same relative distinguished names, written last to first as RFC 4514 writes them, each the same set of attributes. Attributes are compared by type, and by value ignoring case and runs of spaces, as `caseIgnoreMatch` of RFC 4517 does |
| `tls_client_auth_san_dns` | A DNS name, at most 253 characters, of labels of letters, digits and `-`, the first label possibly `*` | A DNS name of the subject alternative names, ignoring case. `*` is not a wildcard here: it matches only a certificate that holds the same `*` |
| `tls_client_auth_san_uri` | An absolute URI with a scheme, at most 2000 characters, all of them printable ASCII without spaces | A URI of the subject alternative names, byte for byte |
| `tls_client_auth_san_ip` | An IPv4 or IPv6 address, kept as Hodor writes it: `2001:db8::1`, never `2001:0db8:0:0:0:0:0:1` | An IP address of the subject alternative names, compared as addresses |
| `tls_client_auth_san_email` | An email address, at most 254 characters, all of them printable ASCII without spaces, with one `@` and something on each side | An email address of the subject alternative names: the part before `@` byte for byte, the domain ignoring case |

A value that breaks its rule, a second member, or a member on a client of any other method is refused with `oauth.client_certificate_subject_invalid`. A client with a member needs no principal, and may act as a workload as any client may. A change of the member, or of the method, holds from the next request; the tokens already issued stay as they are.

How the certificate is checked at the token endpoint is in [a certificate of the tenant's authorities, or of the client's keys](#a-certificate-of-the-tenants-authorities-or-of-the-clients-keys).

### Authorities for client certificates

Issue-146. A tenant keeps its own list of the authorities whose certificates may authenticate its clients of `tls_client_auth` with a [subject value](#the-certificate-of-a-client-of-mutual-tls) ([Decision 0087](../../decisions/0087-certificates-of-clients-that-are-not-workloads.md)). They are not [trust domains](keys.md#trust-domains): a trust domain's authorities vouch for SPIFFE identities under its name, and for nothing else; these vouch for a company's certificates, whatever their names, and only for clients of a subject value.

- **An authority is a certificate**, given in PEM or as its DER encoding in base64, at most 16 kibibytes. It must read as exactly one certificate, have the basic constraint of an authority, be usable as an anchor of a path, and be within its validity when it is given. Otherwise `oauth.client_certificate_authority_invalid`.
- **It has a name**, 1 to 200 characters, for the people who manage it.
- **At most 20 per tenant** (`oauth.client_certificate_authority_too_many`), and the same certificate only once, by the SHA-256 of its DER encoding (`oauth.client_certificate_authority_taken`).
- **What is shown of it**: its identifier, its name, the subject and issuer as RFC 4514 writes them, the start and end of its validity, the SHA-256 of its DER encoding in lowercase hexadecimal, when it was added, and the certificate in PEM. Nothing of it is secret.
- **Removing it** holds from the next request: a certificate it issued no longer authenticates anyone. Tokens already bound to such a certificate stay as they are. An authority past its end stays listed, and anchors nothing.
- **Only the tenant's own.** A path is built to the authorities of the client's tenant alone, never to those of another tenant, of a trust domain or of the system.

An authority that issues certificates to anyone, such as a public one, would let in anyone whose certificate holds a matching name. Add only the authorities of the organizations the tenant's clients belong to.

## Resource servers

A resource server is an interface that accepts Hodor's access tokens. Its identifier is the audience of those tokens and the `resource` a client names in a request ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)).

| Field | Meaning |
|---|---|
| Identifier | A `ResourceServerId` |
| Application | The application that exposes it; an application has at most one resource server. Never changes |
| Audience | An absolute address, `https://…` or `urn:…`, without a fragment, at most 255 printable characters. Unique in the tenant and never changed, since tokens already issued name it |
| Name | For administrators and the consent page. Same rule as an application's name |
| Scopes | What it defines, each with a name and a description of up to 200 characters. At most 100 |
| Types of authorization details | The [types](#types-of-authorization-details) a detail of `authorization_details` may have for its interface, each with a JSON Schema and the words of the consent page. At most 20 |

A scope name follows the rule of [scopes a client may ask for](#scopes-a-client-may-ask-for), is unique within the resource server and is none of the names OpenID Connect defines, `openid`, `profile`, `email`, `address`, `phone` and `offline_access`, nor `groups`, which Hodor answers itself ([the `groups` claim](#the-groups-claim)).

Three of Hodor's own interfaces are resource servers a tenant registers like any other, by their audience: [the Authorization API](authorization.md#who-may-ask), `urn:hodor:authorization`, [the SCIM server](provisioning.md#who-may-call), `urn:hodor:scim`, and the signing of intermediates by [the tenant's certificate authority](keys.md#who-may-sign), `urn:hodor:certificate-authority`. All three check the tokens presented to them in one way, through the resource access use case: the signature by a published key of the tenant, the tenant's issuer, the expiry, the certificate of a [bound token](#certificate-bound-access-tokens) and the [DPoP](#dpop) proof of a token bound to a key, the audience, the register of access tokens, and an enabled client of an enabled application. Which scope opens what is each interface's own rule.

## Operations

| Use case | What it does |
|---|---|
| Create, change, enable and disable an application | Name and first party; the status |
| Create a client | Checks the settings against [what a client may be](#what-a-client-may-be); a confidential client with a secret method gets its first secret, returned once |
| Change a client | Replaces its settings, all checked again |
| Rotate a client's secret | Makes a new secret, returned once, and shortens or ends the old ones as [the rules](#secrets) say |
| Revoke a client's secret | Ends one secret at once |
| Add and remove a client's key | For a confidential client without a key set address: keys of any use for `private_key_jwt` and `self_signed_tls_client_auth`, keys of `use` `enc` alone for any other method ([keys](#keys)) |
| Add, read, list and remove an [authority for client certificates](#authorities-for-client-certificates) | The tenant's authorities; at most 20 |
| Enable and disable a client | |
| Is an allowed origin | Whether an enabled client of an enabled application of the tenant lists an origin among its [allowed origins](#allowed-origins): what [calls from a browser on another origin](#calls-from-a-browser-on-another-origin) are answered by |
| Create and change a resource server | Name and scopes; the audience is fixed |
| Register, change and remove a type of authorization details; check a detail against one | On a resource server ([rich authorization requests](#rich-authorization-requests)) |
| Read and list | An application, the tenant's applications, a client, an application's clients, a resource server by identifier or by audience, the tenant's resource servers, an authority for client certificates, the tenant's authorities |
| Find applications, find an application's clients | A page of [the list](../../api/admin-conventions.md#lists) `APPLICATIONS` or `CLIENTS`, read with a `ListQuery`: its filters, its search and its order |

Changes use optimistic locking: a change made from a copy someone else has changed since is refused with a conflict, and nothing is stored.

Administrators reach these use cases through [the administration interface](../../api/admin-api.md#applications-clients-and-resource-servers), the console's applications screens ([the admin console](../admin-console.md#screens)) and `hodor-cli application`, `hodor-cli client` and `hodor-cli resource-server` (Issue-54). They need the permissions `applications:read` and `applications:write` ([the authorization context](authorization.md#permissions)).

### The command-line tool

For an operator who can reach the database, as for tenants and identity providers. The commands need `HODOR_DATABASE_URL` and name the tenant by its slug; what they do is in the audit log with Hodor itself as the actor.

| Command | What it does |
|---|---|
| `hodor-cli application add --tenant acme --name Billing [--first-party]` | Registers an application, enabled; third party unless `--first-party` is given. Prints its identifier |
| `hodor-cli application list --tenant acme [--filter <field>=<value> ...] [--search <text>] [--sort <field>\|-<field>]` | One line per application [the options read](../../api/admin-conventions.md#the-fields-of-each-list): identifier, status, first or third party, name |
| `hodor-cli application disable --tenant acme --id …`, `enable` | |
| `hodor-cli client add --tenant acme --application … --name … --type confidential --grant authorization_code --redirect-uri https://… --scope openid` | Creates a client. `--grant`, `--redirect-uri`, `--post-logout-redirect-uri`, `--scope` and `--response-type` are given once per value, a [response type](#response-types-of-a-client) of two words in quotes, `code` alone unless given; `--method` chooses the authentication method, `--secret-days` the lifetime of the first secret, `--without-pkce` lets a confidential client redeem a code without PKCE, `--id-token-algorithm` signs its ID tokens with `RS256`, `PS256` or `EdDSA` instead of `ES256`, `--userinfo-signed-response-alg` signs its [UserInfo answers](#signed-userinfo-answers) with one of the four, `--authorization-signed-response-alg` signs its [signed answers](#signed-answers) with `RS256`, `PS256` or `EdDSA` instead of `ES256`, `--introspection-signed-response-alg` signs its [introspection answers](#signed-introspection-answers) with `RS256`, `PS256` or `EdDSA` instead of `ES256`, `--request-object-signing-alg` chooses its [request object algorithm](#request-objects), `ES256`, `RS256`, `PS256` or `none`, `--require-pushed-authorization-requests` has every request of it [pushed](#pushed-authorization-requests) first, `--request-uri`, once per value, gives it a [request object address](#request-object-addresses), checked with the development exception of `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` as the server has it, `--backchannel-logout-uri` gives it a [back-channel logout address](#the-back-channel-logout-address), checked with the development exception of `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` as the server has it, `--backchannel-logout-session-required` records that it needs `sid`, `--frontchannel-logout-uri` gives it a [front-channel logout address](#the-front-channel-logout-address), `--frontchannel-logout-session-required` records that it needs `iss` and `sid` in it, `--allowed-origin`, given once per origin, gives it its [allowed origins](#allowed-origins), `--subject-type pairwise` makes it [pairwise](#pairwise-subject-identifiers), `--sector-identifier-uri` gives it a [sector identifier address](#the-sector-identifier-address), fetched through a guarded client with the same development exception, `--jwks-uri` gives a confidential client its [key set address](#keys-at-the-clients-address), checked with the same development exception, `--id-token-encrypted-response-alg` and `--id-token-encrypted-response-enc`, `--userinfo-encrypted-response-alg` and `--userinfo-encrypted-response-enc` have its ID tokens and UserInfo answers [encrypted](#encrypted-answers) to a key at that address, and `--request-object-encryption-alg` and `--request-object-encryption-enc` name how it [encrypts its request objects](#encrypted-request-objects), `--principal` binds it to a service account or an agent, `--exchange-rule '<subject audience>=><audience>'`, once per rule, gives an agent's client its exchange rules, `--spiffe-id` and `--linkerd-identity` bind a service account's client using `spiffe_jwt`, `spiffe_x509`, `tls_client_auth` or `linkerd_identity` to [its workload's identity](#an-identity-forwarded-by-a-proxy), `--tls-client-auth-subject-dn`, `--tls-client-auth-san-dns`, `--tls-client-auth-san-uri`, `--tls-client-auth-san-ip` and `--tls-client-auth-san-email`, one of them, give a client using `tls_client_auth` its [subject value](#the-certificate-of-a-client-of-mutual-tls), and `--bound-tokens` asks for [certificate-bound access tokens](#certificate-bound-access-tokens), and `--dpop-bound-tokens` has every token request of it come with a [DPoP](#dpop) proof, and `--security-profile fapi2_security` holds it to the [FAPI 2.0 Security Profile](#security-profiles), `--security-profile fapi2_message_signing` to [FAPI 2.0 Message Signing](#fapi-20-message-signing), `--security-profile fapi1_advanced` to [FAPI 1.0 Advanced](#fapi-10-advanced), and `--browser-access-tokens` [marks it for access tokens through the browser](#the-mark-for-access-tokens-through-the-browser), with `--browser-access-token-scope`, once per scope and only beside it, for the scopes of the mark; the mark is recorded as set by Hodor. `--grant urn:openid:params:grant-type:ciba` gives it [backchannel authentication](#which-clients), in poll mode unless `--backchannel-delivery-mode ping` or `push` chooses another, with `--backchannel-notification-endpoint` its [notification endpoint](#the-notification-endpoint), checked with the development exception of `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` as the server has it, and `--backchannel-signing-alg` its backchannel authentication request signing algorithm, `ES256`, `RS256` or `PS256`. `--grant urn:ietf:params:oauth:grant-type:device_code` gives it the [device authorization grant](#which-clients-may-poll), and `--grant urn:ietf:params:oauth:grant-type:jwt-bearer` the [JWT bearer grant](#which-clients-may-present-an-assertion). `--authorization-details-type`, once per value, gives it the [types of authorization details it may ask for](#which-types-a-client-may-ask-for). Prints the `client_id` and, for a client with a secret method, the secret, once |
| `hodor-cli client list --tenant acme --application … [--filter …] [--search …] [--sort …]` | One line per client the options read: `client_id`, status, type, authentication method, name |
| `hodor-cli client rotate-secret --tenant acme --id … [--lifetime-days 365] [--keep-previous-days 7]` | Gives a client a new secret and prints it, once |
| `hodor-cli client disable --tenant acme --id …`, `enable` | |
| `hodor-cli resource-server add --tenant acme --application … --audience https://api.example.com --name … --scope 'invoices:read=Read your invoices'` | Registers the resource server of an application; `--scope` is given once per scope, as its name, `=` and its description |
| `hodor-cli resource-server list --tenant acme` | One line per resource server: identifier, audience, name, scopes |
| `hodor-cli resource-server details-types --tenant acme --resource-server …` | One line per [type of authorization details](#types-of-authorization-details) of the resource server: identifier, type, its name in English |
| `hodor-cli resource-server add-details-type --tenant acme --resource-server … --type payment_initiation --schema payment.schema.json --name 'en=Payment' --summary 'en=Pay {/instructedAmount/amount} {/instructedAmount/currency} to {/creditorName}'` | Registers a type: `--schema` names a file of JSON; `--name` and `--summary` are given once per language, as its tag, `=` and the text, English required. Prints its identifier |
| `hodor-cli resource-server change-details-type --tenant acme --id … --schema … --name … --summary …` | Replaces its schema and display, every option required as for adding |
| `hodor-cli resource-server remove-details-type --tenant acme --id …` | Removes it, and removes it from every client's allowed types |
| `hodor-cli resource-server check-details-type --tenant acme --id … --detail detail.json` | Checks the detail in the file against the type, as a request would: prints the first failure, by its JSON pointer, or the summary in each language; exits with 1 on a failure. Changes nothing |
| `hodor-cli client-certificate-authority add --tenant acme --name … --certificate authority.pem` | Adds an [authority for client certificates](#authorities-for-client-certificates) from a file in PEM. Prints its identifier and the SHA-256 of the certificate |
| `hodor-cli client-certificate-authority list --tenant acme` | One line per authority: identifier, the SHA-256 of the certificate, the end of its validity, name, subject |
| `hodor-cli client-certificate-authority remove --tenant acme --id …` | Removes one |
| `hodor-cli assertion-issuer add --tenant acme --issuer … --name … (--key '<JSON Web Key>' … \| --jwks-uri …) --client … [--algorithm ES256 …] --scope … [--most-lifetime-seconds 300] --subject-rule user_id` | Names an [issuer of assertions](#the-issuers-of-assertions-a-tenant-trusts), with its keys, `--key` once per key, or its key set address; `--client`, `--algorithm` and `--scope` once per value. `--subject-rule linked_identity --identity-provider …` maps `sub` through the links of one identity provider, and `--subject-rule workload_bindings --binding '<subject>=<workload identifier>'`, once per binding, to workloads. Prints `issuer <id>` |
| `hodor-cli assertion-issuer list --tenant acme` | One line per issuer of assertions: identifier, issuer, how many keys or its key set address, subject rule, name |
| `hodor-cli assertion-issuer remove --tenant acme --id …` | Removes an issuer of assertions, which stops its tokens at once, and prints `removed <id>` |

Changing a client's settings, ending one secret and managing keys are done through the administration interface or the console; changing an issuer of assertions through the administration interface.

### Events

| Event type | When |
|---|---|
| `oauth.application_created`, `oauth.application_changed` | An application was registered or changed; carry its identifier and name |
| `oauth.application_enabled`, `oauth.application_disabled` | |
| `oauth.client_created`, `oauth.client_changed` | Carry the client, its application, its type and its principal, if it has one |
| `oauth.client_browser_access_tokens_marked` | A client was [marked for access tokens through the browser](#the-mark-for-access-tokens-through-the-browser), when it was made or by a change, or the scopes of its mark changed; carries the client, its application and the scopes of the mark |
| `oauth.client_browser_access_tokens_unmarked` | The mark was removed; carries the client and its application |
| `oauth.client_enabled`, `oauth.client_disabled` | |
| `oauth.client_secret_issued`, `oauth.client_secret_revoked` | Carry the client and the secret's identifier, and when it expires; never the secret or its hash |
| `oauth.client_key_added`, `oauth.client_key_removed` | Carry the client and the `kid` |
| `oauth.client_certificate_authority_added`, `oauth.client_certificate_authority_removed` | Carry the authority's identifier, its name and the SHA-256 of its certificate |
| `oauth.resource_server_created`, `oauth.resource_server_changed` | Carry the resource server and its audience |
| `oauth.authorization_details_type_created`, `_changed`, `_removed` | A [type of authorization details](#types-of-authorization-details) was registered, changed or removed |

### Ports

| Port | Purpose |
|---|---|
| `ApplicationStore` | Store, change and load applications; find a page of a list's query |
| `ClientStore` | Store, change and load clients with their secrets and keys; find the clients bound to a workload's identity, the clients marked for access tokens through the browser, and the clients that list an allowed origin; find a page of a list's query among an application's clients |
| `ClientRegistrationStore` | Loads the tenant's registration settings, to refuse a client held to a profile while they allow `open`; given with `with_registration_settings`. Without it, nothing is refused for them |
| `ResourceServerStore` | Store, change and load resource servers; find one by audience |
| `AuthorizationDetailsTypeStore` | Store, change, remove and load [types of authorization details](#types-of-authorization-details) |
| `ClientCertificateAuthorityStore` | Store, list, load and remove the tenant's authorities for client certificates |
| `CertificateCheck` | Reads an authority given by an administrator, and a client's certificate: its subject and alternative names, its validity and its public key; checks a path to authorities. The cryptography adapter |
| `Digest` | SHA-256, from the kernel |
| `RandomSource` | The random bytes of a secret, from the kernel |
| `DestinationCheck` (kernel) | Checks a back-channel logout address, a sector identifier address and a key set address when they are set; the guarded client |
| `HttpClient` (kernel) | Fetches a sector identifier address when it is set; the guarded client |

## Storage

Every table is a tenant table under row-level security, in the schema `oauth`. References between them include the tenant, so a row can only name a row of its own tenant.

### `oauth.application`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `name` | `text` | |
| `first_party` | `boolean` | |
| `status` | `text` | `enabled` or `disabled` |
| `created_at`, `updated_at` | `timestamptz` | |
| `version` | `integer` | For optimistic locking |

### `oauth.client`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `application_id` | `uuid` | References `oauth.application` |
| `name`, `client_type`, `authentication_method`, `status` | `text` | A check constraint keeps a public client on `none`, and another (`client_method_known`) the method among the nine (`self_signed_tls_client_auth` since migration 0129) |
| `grant_types`, `redirect_uris`, `post_logout_redirect_uris`, `allowed_scopes` | `text[]` | Redirect addresses of both kinds are compared byte for byte (`COLLATE "C"`) |
| `response_types` | `text[]` | The [response types](#response-types-of-a-client), each written as the table writes it. Check constraints allow only the eight of the table (`client_response_types_known`, the four that return an access token since migration 0125), at least one with the `authorization_code` grant and none without it; `{code}` for a client with that grant made before it existed (migration 0112) |
| `browser_access_tokens` | `jsonb` | The [mark for access tokens through the browser](#the-mark-for-access-tokens-through-the-browser), or null (migration 0125): `{"scopes": […], "marked_by": {"kind": "user", "id": …}, "marked_at": "…"}`, who set it written as the actor of an event is. Check constraints keep it an object (`client_browser_access_tokens_shape`), allow it only with the `authorization_code` grant and without certificate-bound access tokens (`client_browser_access_tokens_need_code`) or DPoP-bound ones (`client_dpop_bound_no_browser_access_tokens`), and allow a type that returns an access token only with it (`client_browser_access_tokens_for_token_types`). The partial index `client_marked_for_browser_access_tokens` finds the marked clients of a tenant |
| `require_pkce` | `boolean` | A check constraint keeps it true for a public client |
| `principal_id` | `uuid` | The workload the client acts as, or null. Not a reference: contexts do not reference each other's tables. Check constraints allow it only with `client_credentials` and, besides, `urn:ietf:params:oauth:grant-type:token-exchange`, and require it with the latter |
| `spiffe_id` | `text` | The [SPIFFE identifier](#the-spiffe-identifier-of-a-client), or null, compared byte for byte (`COLLATE "C"`). Check constraints keep its shape (`client_spiffe_id_shape`), hold each method to its identity (`client_identity_of_its_method`, migration 0080, changed by migration 0129: `spiffe_jwt` and `spiffe_x509` a SPIFFE identifier, `tls_client_auth` one of the two identities or a subject value) and require a principal with it (`client_spiffe_id_needs_principal`). The partial index `client_spiffe_id_bound` (migration 0084, which replaced the unique index of migration 0078) finds its clients; the store keeps it to one principal per tenant, checking under a transaction-scoped advisory lock on the tenant and the identifier before it writes a bound client |
| `linkerd_identity` | `text` | The [Linkerd identity](#the-spiffe-identifier-of-a-client) of a client using `linkerd_identity` or `tls_client_auth`, or null, compared byte for byte (`COLLATE "C"`). Check constraints keep its shape (`client_linkerd_identity_shape`), its method (`client_identity_of_its_method`) and a principal with it (`client_linkerd_identity_needs_principal`). The partial index `client_linkerd_identity_bound` (migration 0084, which replaced the unique index of migration 0080) finds its clients, and the store keeps it to one principal per tenant as for `spiffe_id` |
| `certificate_bound_access_tokens` | `boolean` | Whether the client asks for [certificate-bound access tokens](#certificate-bound-access-tokens); `false` for a client made before it existed (migration 0082). A check constraint (`client_certificate_bound_not_linkerd`) refuses it with `linkerd_identity` |
| `dpop_bound_access_tokens` | `boolean` | Whether every token request of the client must come with a [DPoP](#dpop) proof; `false` for a client made before it existed (migration 0128). A check constraint (`client_dpop_bound_no_browser_access_tokens`) refuses it together with the mark for access tokens through the browser |
| `security_profile` | `text` | The [security profile](#security-profiles) the client is held to, `fapi2_security`, `fapi2_message_signing`, `fapi1_advanced` or `fapi_ciba`, or null, as for every client made before it existed (migration 0132). A check constraint (`client_security_profile_known`) keeps it to the profiles built, `fapi2_message_signing` among them since migration 0141, `fapi1_advanced` since migration 0140 and `fapi_ciba` since migration 0147; the rules of the profile are checked by the domain, when the client is saved and when it is used |
| `exchange_rules` | `jsonb` | The exchange rules, a list of `{"subject_audience": …, "audience": …}`; empty unless the client has the token exchange grant |
| `id_token_algorithm` | `text` | `ES256`, `RS256`, `PS256` or `EdDSA`, by a check constraint (`PS256` and `EdDSA` since migration 0109); `ES256` for a client made before it existed |
| `userinfo_signed_response_alg` | `text` | `ES256`, `RS256`, `PS256` or `EdDSA`, by a check constraint, or null for a client whose UserInfo answers are JSON, as for every client made before it existed (migration 0109) |
| `authorization_signed_response_alg` | `text` | `ES256`, `RS256`, `PS256` or `EdDSA`, by a check constraint (`client_authorization_signed_response_alg_known`); `ES256` for a client made before it existed (migration 0133) |
| `introspection_signed_response_alg` | `text` | `ES256`, `RS256`, `PS256` or `EdDSA`, by a check constraint (`client_introspection_signed_response_alg_known`); `ES256` for a client made before it existed (migration 0134) |
| `request_object_signing_alg` | `text` | `ES256`, `RS256`, `PS256` or `none`, by a check constraint, or null when none is chosen, as for every client made before it existed |
| `id_token_encrypted_response_alg`, `id_token_encrypted_response_enc`, `userinfo_encrypted_response_alg`, `userinfo_encrypted_response_enc` | `text` | The client's [encrypted answers](#encrypted-answers), or null, as for every client made before they existed (migration 0138). Check constraints keep each to its names (`client_encryption_algorithms_known`), each `_enc` to a client whose `_alg` is set (`client_encryption_enc_needs_alg`), and all of them to a confidential client (`client_encryption_confidential`). That a key fits is checked by the domain |
| `request_object_encryption_alg`, `request_object_encryption_enc` | `text` | How the client [encrypts its request objects](#encrypted-request-objects): `RSA-OAEP-256` or `ECDH-ES`, and one of the four content encryptions, or null (migration 0138), held by the same two constraints |
| `authorization_encrypted_response_alg`, `authorization_encrypted_response_enc` | `text` | How the authorization endpoint's [signed answers](#signed-answers) are [encrypted](#encrypted-answers) to the client, or null (migration 0138), held by the same three constraints |
| `introspection_encrypted_response_alg`, `introspection_encrypted_response_enc` | `text` | How its [signed introspection answers](#signed-introspection-answers) are [encrypted](#encrypted-answers) to the client, or null (migration 0138), held by the same three constraints |
| `require_pushed_authorization_requests` | `boolean` | Whether its requests must be pushed; `false` for a client made before it existed |
| `backchannel_token_delivery_mode` | `text` | The [backchannel token delivery mode](#which-clients), `poll`, `ping` or `push`, or null (migration 0135; `ping` and `push` since migration 0144). A check constraint (`client_backchannel_delivery_mode_known`) keeps it to the three, and another (`client_backchannel_needs_grant`) requires it with the grant `urn:openid:params:grant-type:ciba` and allows it only with it |
| `backchannel_client_notification_endpoint` | `text` | The [notification endpoint](#the-notification-endpoint), or null (migration 0144). At most 2000 characters, `https://` or `http://`, compared byte for byte (`COLLATE "C"`); a check constraint (`client_backchannel_notification_endpoint_needs_mode`) requires it with the `ping` and `push` modes and allows it only with them |
| `backchannel_authentication_request_signing_alg` | `text` | The [backchannel authentication request signing algorithm](#signed-requests), `ES256`, `RS256` or `PS256`, or null (migration 0135), by a check constraint (`client_backchannel_signing_alg_known`); allowed only with the grant (`client_backchannel_signing_alg_needs_grant`) |
| `request_uris` | `text[]` | The [request object addresses](#request-object-addresses), compared byte for byte (`COLLATE "C"`); empty for a client made before it existed. Check constraints allow at most 10, and any only with the `authorization_code` grant |
| `backchannel_logout_uri` | `text` | The [back-channel logout address](#the-back-channel-logout-address), or null. At most 2000 characters, `https://` or `http://`, compared byte for byte (`COLLATE "C"`); a check constraint allows it only with the `authorization_code` grant |
| `backchannel_logout_session_required` | `boolean` | `false` for a client made before it existed; a check constraint allows `true` only with an address |
| `frontchannel_logout_uri` | `text` | The [front-channel logout address](#the-front-channel-logout-address), or null (migration 0124). At most 2000 characters, `https://` or `http://`, compared byte for byte (`COLLATE "C"`); a check constraint (`client_frontchannel_logout_needs_code`) allows it only with the `authorization_code` grant. That it shares its site with a redirect address is checked by the domain, as the rules of redirect addresses are |
| `frontchannel_logout_session_required` | `boolean` | `false` for a client made before it existed; a check constraint allows `true` only with an address |
| `allowed_origins` | `text[]` | The [allowed origins](#allowed-origins), as a browser writes them, compared byte for byte (`COLLATE "C"`); empty for a client made before it existed (migration 0149). A check constraint (`client_allowed_origins_bound`) allows at most 10. The index `client_allowed_origins_idx`, a GIN index of the column, finds the clients of an origin |
| `subject_type` | `text` | `public` or `pairwise`, by a check constraint; `public` for a client made before it existed. A check constraint allows `pairwise` only with the `authorization_code` grant |
| `default_max_age` | `integer` | The default max age in seconds, or null. A check constraint keeps it from 0 to 31 536 000 |
| `default_acr_values` | `text[]` | The default assurance levels, in order; empty for a client made before it existed |
| `require_auth_time` | `boolean` | `false` for a client made before it existed. A check constraint (`client_sign_in_defaults_need_code`) allows a default max age, default assurance levels and `true` here only with the `authorization_code` grant |
| `sector_identifier_uri` | `text` | The [sector identifier address](#the-sector-identifier-address), or null. At most 2000 characters, `https://` or `http://`, compared byte for byte (`COLLATE "C"`); a check constraint allows it only for a pairwise client |
| `jwks_uri` | `text` | The [key set address](#keys-at-the-clients-address), or null (migration 0122). At most 2000 characters, `https://` or `http://`, compared byte for byte (`COLLATE "C"`); a check constraint (`client_jwks_uri_needs_private_key_jwt` until migration 0138, which since migration 0129 also allows `self_signed_tls_client_auth`, `client_jwks_uri_confidential` since) allows it only for a confidential client. A client never has both an address and rows in `oauth.client_key`: every change and every key added is checked against it |
| `application_type` | `text` | `web` or `native`, by a check constraint (`client_application_type_known`), or null, as for every client an administrator makes (migration 0123) |
| `client_uri`, `logo_uri`, `policy_uri`, `tos_uri` | `text` | The [addresses a person is shown](#addresses-a-person-is-shown), or null. A check constraint (`client_display_uris_https`) keeps each to `https://` and at most 2000 characters (migration 0123) |
| `registered` | `boolean` | Whether the client registered itself at [the registration endpoint](#the-registration-endpoint); `false` for every client made before it existed (migration 0123) |
| `registered_from` | `bytea` | The SHA-256 of the address a registered client was registered from, as [the client address](../../api/api-spec.md#the-client-address) reads it, or null when the address was not known. A check constraint (`client_registered_from_shape`) keeps it to 32 bytes and to registered clients. The partial index `client_registered_from_idx`, on the tenant, this column and `created_at` for registered clients, counts [the registrations of an address](#bounds-of-registration) (migration 0123) |
| `initiate_login_uri` | `text` | The [login initiation address](#the-login-initiation-address), or null, compared byte for byte (`COLLATE "C"`). A check constraint (`client_initiate_login_uri_https`) keeps it to `https://` and at most 2000 characters (migration 0126) |
| `registration_token_hash` | `bytea` | The SHA-256 of a registered client's [registration access token](#the-registration-access-token), or null for a client an administrator made and one registered before it existed. A check constraint (`client_registration_token_shape`) keeps it to 32 bytes and to registered clients (migration 0126) |
| `certificate_subject_kind`, `certificate_subject` | `text` | The [subject value](#the-certificate-of-a-client-of-mutual-tls) of a client using `tls_client_auth`, or both null (migration 0129): the member, `subject_dn`, `san_dns`, `san_uri`, `san_ip` or `san_email`, and its value, compared as the member says by the domain. Check constraints keep both or neither (`client_certificate_subject_whole`), the member among the five (`client_certificate_subject_kind_known`), the value to at most 2000 characters, and the pair to `tls_client_auth` without a workload's identity (`client_identity_of_its_method`) |
| `access_token_seconds`, `id_token_seconds`, `refresh_token_seconds`, `refresh_idle_seconds`, `consent_seconds` | `integer` | The token policy |
| `created_at`, `updated_at` | `timestamptz` | |
| `version` | `integer` | For optimistic locking; secrets and keys are stored with the client under the same version |

### `oauth.client_secret`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `client_id`, `id` | `uuid` | Primary key; the client is referenced and its secrets go with it |
| `secret_hash` | `bytea` | SHA-256 of the secret; 32 bytes, unique in the tenant |
| `created_at`, `expires_at` | `timestamptz` | |

A revoked or replaced secret is deleted: there is nothing to keep about a secret that no longer works.

### `oauth.client_key`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `client_id` | `uuid` | The client is referenced and its keys go with it |
| `key_id` | `text` | The `kid`; primary key with the tenant and the client |
| `jwk` | `jsonb` | The public key; a check constraint refuses one with a private part |
| `position` | `integer` | The order the keys were added in |
| `added_at` | `timestamptz` | |

### `oauth.client_certificate_authority`

The [authorities for client certificates](#authorities-for-client-certificates) of a tenant (migration 0129).

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `name` | `text` | 1 to 200 characters, by a check constraint |
| `certificate` | `bytea` | The DER encoding; at most 16 kibibytes, by a check constraint. Public, so not sealed |
| `fingerprint` | `text` | The SHA-256 of `certificate` in lowercase hexadecimal; unique in the tenant |
| `subject`, `issuer` | `text` | As RFC 4514 writes them, for people |
| `not_before`, `not_after` | `timestamptz` | Its validity |
| `added_at` | `timestamptz` | |

The store refuses a 21st authority under a transaction-scoped advisory lock on the tenant, so that two additions at once cannot pass the bound together.

### `oauth.resource_server` and `oauth.resource_server_scope`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `application_id` | `uuid` | References `oauth.application`; unique in the tenant |
| `audience` | `text` | Unique in the tenant, compared byte for byte |
| `name` | `text` | |
| `created_at`, `updated_at`, `version` | | As for applications |

`oauth.resource_server_scope` holds `tenant_id`, `resource_server_id`, `name` and `description`, with the tenant, the resource server and the name as primary key, in the order they were given (`position`).

## Authorization endpoint

Issue-55. The authorization endpoint is where a client sends a person's browser to ask for an authorization code ([RFC 6749](https://www.rfc-editor.org/rfc/rfc6749#section-4.1)) and, since Issue-127, for an ID token, alone or beside the code, and since Issue-128, for a marked client, for an access token, alone or beside either ([response types and modes](#response-types-and-modes)). It is at `/tenants/{slug}/oauth2/authorize` and answers `GET` with the parameters in the query, and `POST` with them in a form (`application/x-www-form-urlencoded`); a `POST` with another body is answered with Hodor's own page, `oauth.authorization_form_expected`. A browser does not send the session cookie with a form another site posts (the cookie is `SameSite=Lax`), so a request by `POST` always has the person sign in. Its sequence is [sequence 2](../../protocols/sequences.md#2-oauth-20-authorization-code-with-pkce).

The **issuer** of the tenant is `{HODOR_PUBLIC_URL}/tenants/{slug}`, without a slash at the end. Every successful answer and every error sent back to a client carries it as `iss` ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)), so that a client talking to several servers knows which one answered. Discovery (Issue-59) advertises the same value.

**A tenant with a host has a second issuer** ([Decision 0131](../../decisions/0131-a-tenants-own-host.md)). On its [host](tenant.md#a-tenants-host), every address of the tenant is answered without the path prefix and the issuer is `https://{host}`, with `:{HODOR_TENANT_HOST_PORT}` when that port is not 443; the installation's address keeps `{HODOR_PUBLIC_URL}/tenants/{slug}`. Throughout this page, "the issuer" and "the tenant's issuer" are **the issuer of the address the request reached**, and an address written `{issuer}/oauth2/…` is under it:

- every `iss` written for a request, in a token, a redirect, a signed or encrypted answer, a logout token or a notification, is that issuer;
- every `aud` checked, of a client assertion, a request object or a hint, must hold that issuer, and a DPoP proof's `htu` must be the address the request reached;
- a pending or pushed authorization request, a code, a family of refresh tokens, a device request, a backchannel authentication request and its notification, and a back-channel logout delivery record the host they were made on, or none for the installation's address (migration 0193), and at the other address are unknown, answered as an unknown one is: `invalid_grant`, or `invalid_request_uri` for a pushed request;
- an access token is taken by UserInfo, introspection, the Authorization API, the SCIM server and the signing of intermediates only when its `iss` is that issuer, and introspection answers `{"active": false}` for a token of the other;
- clients, their secrets and keys, consents, the published key set, registration access tokens and initial access tokens are the tenant's, good at both addresses; a registration made on the host answers its `registration_client_uri` on the host.

### Checking the request

Nothing is shown and nothing is stored until the request has been checked. The checks are made in this order, and the first that fails decides the answer.

**First, whether the request may be answered at its redirect address at all.** Until the client and its redirect address are known to be genuine, an error is never sent to the address the request names, because that address could be anyone's ([RFC 6749, section 4.1.2.1](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1)). These failures are answered with a page of Hodor's own, status `400`, that says the request cannot be answered and names the reason by its code:

| Failure | Code |
|---|---|
| `client_id` missing, given twice, or not the identifier of a client of this tenant | `oauth.authorization_client_unknown` |
| The client or its application is disabled | `oauth.authorization_client_unknown` |
| The client may not use the authorization code (it has no redirect address) | `oauth.authorization_client_unknown` |
| `redirect_uri` missing or given twice | `oauth.authorization_redirect_uri_missing` |
| `redirect_uri` is not, character for character, one of the client's redirect addresses | `oauth.authorization_redirect_uri_unregistered` |

`redirect_uri` is required even when the client has only one redirect address. OpenID Connect requires it, and requiring it always leaves one rule instead of two.

A client of another tenant is unknown here: the client is looked up only in the tenant the address names.

**Then, everything else, answered at the redirect address.** From here on, an error is sent back to the redirect address with `error`, `error_description`, `state` when the request had one, and `iss`, in the [response mode](#response-modes) the answer would have had: the `response_mode` of the request when it is one Hodor offers and the type allows, otherwise the default of the `response_type` when it can be read, otherwise the query. An error to a request for `id_token` therefore comes back in the fragment, as a success would:

| Failure | `error` |
|---|---|
| A parameter other than `resource` is given more than once | `invalid_request` |
| `request` is given: it is read as a [request object](#request-objects), whose checks come first | `invalid_request_object` |
| `request_uri` is given: it is read as the reference of a [pushed request](#using-the-reference), or as the address of a [request object at the client's address](#request-objects-at-a-clients-address), whose checks come first | `invalid_request_uri` |
| The client or the tenant [requires pushed requests](#requiring-pushed-requests), and the request was not pushed | `invalid_request` |
| `response_type` is missing | `invalid_request` |
| `response_type` is not one of the eight [response types](#response-types-of-a-client), `code`, `id_token`, `code id_token`, `none`, `token`, `id_token token`, `code token` and `code id_token token`, in any order of its words | `unsupported_response_type` |
| `response_type` is not one of the client's [response types](#response-types-of-a-client), or returns an access token and the client is not [marked](#the-mark-for-access-tokens-through-the-browser) | `unauthorized_client` |
| `response_mode` is given and is not a [response mode](#response-modes) Hodor offers, `query`, `fragment` or `form_post`, or is one the response type does not allow: `query` for a type that returns an ID token or an access token, since a token never goes into a query | `invalid_request` |
| For a type that returns a code: `code_challenge` is missing for a client that requires PKCE (every public client, and a confidential one unless an administrator turned it off) | `invalid_request` |
| For a type that returns a code: `code_challenge_method` is missing or is not `S256`. `plain` is refused: a challenge without a method means `plain` ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636#section-4.3)) | `invalid_request` |
| For a type that returns a code: `code_challenge` is not 43 characters of base64url without padding, the length of a SHA-256 digest | `invalid_request` |
| For a type that returns a code: `dpop_jkt` is not 43 characters of base64url without padding, the thumbprint of a [DPoP](#dpop) key | `invalid_request` |
| `state` or `nonce` is longer than 1024 characters or holds characters outside printable ASCII | `invalid_request` |
| `nonce` is missing for a type that returns an ID token ([OpenID Connect Core, sections 3.2.2.1 and 3.3.2.11](https://openid.net/specs/openid-connect-core-1_0.html#ImplicitAuthRequest)) | `invalid_request` |
| `prompt` holds a value other than `none`, `login`, `consent`, `select_account` and `create`, or `none` with another | `invalid_request` |
| `display` is not `page`, `popup` or `touch` | `invalid_request` |
| `max_age` is not a whole number of seconds from 0 to 31 536 000 | `invalid_request` |
| `login_hint`, `domain_hint`, `ui_locales`, `claims_locales` or `acr_values` is longer than 255 characters | `invalid_request` |
| `claims` is longer than 4096 bytes, names more than 64 claims, or is not written as [the `claims` parameter](#the-claims-parameter) says | `invalid_request` |
| `claims` asks for `acr` with a value or values, and `acr_values` is given too | `invalid_request` |
| `organization` is not the identifier of an organization, a UUID | `invalid_request` |
| `scope` is missing or empty, holds a scope the client may not ask for, or a scope that neither OpenID Connect nor a resource server of the request defines. From Issue-197, `scope` may be left out when `authorization_details` is given and the response type returns no ID token | `invalid_scope` |
| `scope` does not hold `openid` for a type that returns an ID token | `invalid_scope` |
| For a type that returns an access token: `scope` holds a scope other than `openid`, `profile`, `email`, `address`, `phone`, `offline_access` and those of the client's [mark](#the-mark-for-access-tokens-through-the-browser) | `invalid_scope` |
| More than 10 `resource` values; a `resource` that is not an absolute address without a fragment; or one that is not the audience of a resource server of this tenant ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)) | `invalid_target` |
| `authorization_details` with a response type that returns an access token | `invalid_request` |
| `authorization_details` fails a check of [the parameter](#the-parameter): too large, malformed, a type the tenant does not have or the client may not ask for, a string with a formatting character, or a detail its type's schema refuses (Issue-197) | `invalid_authorization_details` |
| `prompt` holds `create` and the tenant's [registration policy](tenant.md#registration-policy) is closed: the tenant does not support the value, and [Initiating User Registration via OpenID Connect](https://openid.net/specs/openid-connect-prompt-create-1_0.html#section-4.1) answers an unsupported value so | `invalid_request` |
| `id_token_hint` is not an ID token this tenant issued to the client: it fails a check that [the end-session endpoint](#logout-initiated-by-the-relying-party) makes of its own hint, a hint [encrypted to the tenant](#an-encrypted-id_token_hint) decrypted first, so a token signed by another tenant's key or naming another issuer is refused here, or its `aud` is another client | `invalid_request` |

**The resource servers of a request.** When the request names resources, they are the resource servers whose audiences it names, and every scope that is not one of OpenID Connect's must be defined by one of them. When it names none, they are the resource servers of the tenant that define the scopes asked for. From Issue-197, the resource server of each type of its `authorization_details` is one of them as well. The resource servers become the audiences of the tokens issued from the code (Issue-56).

A type without a code, `id_token`, `token`, `id_token token` or `none`, has nothing to redeem: `code_challenge`, `code_challenge_method` and `dpop_jkt` are not read for it, as any parameter the endpoint does not use. The response type and the response mode are kept with the request, so that a request that waits for a sign-in or a consent is answered as it asked.

`nonce`, `login_hint`, `domain_hint` and `ui_locales` are kept with the request for the [ID token and the pages](#what-a-request-may-ask-of-the-sign-in); `acr_values` and `max_age` decide [the assurance and the step-up](#assurance-and-step-up), and a request that leaves either out takes the client's [default](#defaults-for-a-sign-in) for it, if the client has one; `organization` names [the organization of the sign-in](#the-organization-of-a-sign-in); the `sub` of `id_token_hint` is kept to [compare with the person](#whether-the-person-must-sign-in); `claims` and `claims_locales` are kept for [the `claims` parameter](#the-claims-parameter), and an `acr` asked through `claims` as essential becomes the request's `acr_values`, so the client's default assurance levels apply only to a request that names levels in neither. Parameters the endpoint does not know are ignored, as RFC 6749 requires.

**The last two checks read the tenant**, its registration policy and its published keys, so they are made once everything else has passed. The hint is checked as the end-session endpoint checks its own: an ID token of this tenant, signed by a key the tenant publishes, with the tenant's issuer, whose expiry is not checked, since OpenID Connect sends an ID token that may have expired long ago as a hint ([section 3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest)). Its `aud` must be the client of the request: it says who that client believes is signed in, and only that client knows the person by that `sub`, which for a [pairwise client](#pairwise-subject-identifiers) is no user identifier. A hint is a hint, never a credential: it decides nothing but whether the browser's session answers the request.

### Request objects

Issue-120. A client may send its request as a **request object**: a JSON Web Token whose claims are the parameters of the request, given by value as `request` ([OpenID Connect Core, section 6](https://openid.net/specs/openid-connect-core-1_0.html#JWTRequests), and [RFC 9101](https://www.rfc-editor.org/rfc/rfc9101)). A request object signed by the client tells Hodor that the request is the client's, and nobody changed it in the browser on the way. How it is checked is [Decision 0045](../../decisions/0045-request-objects-and-pushed-requests.md). A reference, `request_uri`, is either Hodor's own reference to a [pushed request](#pushed-authorization-requests), or the address of a [request object at the client's address](#request-objects-at-a-clients-address), which Hodor fetches and reads as if it had been given by value.

**How a client signs.** Its request object algorithm, its `request_object_signing_alg` of OpenID Connect Registration, says which objects are accepted from it:

| The client's algorithm | Accepted |
|---|---|
| None chosen, the default | An object signed with `ES256`, `RS256` or `PS256` by one of the client's keys, or an unsigned one, since OpenID Connect Registration lets a client that names no algorithm use any the provider offers ([Decision 0091](../../decisions/0091-registered-keys-without-a-kid-and-request-object-addresses-with-a-hash.md)) |
| `ES256`, `RS256` or `PS256` | An object signed with that algorithm by one of the client's keys; any other is refused |
| `none` | An unsigned object only: its header's `alg` is `none` and its signature is empty. A signed one is refused, as OpenID Connect Registration says of every algorithm a client names |

The keys are the client's own: its [keys](#keys) kept by Hodor, or those [at its address](#keys-at-the-clients-address), fetched again first when the object names a `kid` none of them has. Only a client with `private_key_jwt` has either. A client that proves who it is with a secret can therefore send only unsigned objects, when it chose no algorithm or chose `none`. **An unsigned object protects nothing**: anyone who can send a browser to Hodor could have written it, so every check of the endpoint applies to what it holds, exactly as to a request without one.

**Which client.** The object is checked for the client that `client_id` names outside it, looked up in the tenant the address names, as for every request. When `client_id` is not given outside, the object's own `client_id` is read first, only to know which client to check it for. A client of another tenant is unknown there, and its object is never checked: the answer is the page of an unknown client.

**The checks.** They are made in this order, nothing else the object says is used before its signature has been checked, and the first that fails decides the answer, `invalid_request_object`:

| Check | Refused when |
|---|---|
| Size and shape | It is larger than 16 kibibytes, is not three parts of base64url, or its header or claims are not JSON objects |
| Algorithm | The header's `alg` is not one the client's algorithm accepts. The shared-secret algorithms can never be named |
| Key and signature | For a signed object, as for [a client assertion](#checking-a-client-assertion): the header names by `kid` a key the client does not have, or names none while more than one of its keys fits the algorithm, or the signature does not verify over the first two parts exactly as they arrived. For an unsigned object, the third part is not empty |
| `iss` | A signed object has none, or any object has one that is not the client's identifier |
| `client_id` | It is given and is not the client's identifier |
| `aud` | It is given and does not hold the tenant's issuer |
| `exp` | It is given and is in the past, allowing 60 seconds for clocks, or is not a whole number of seconds |
| `nbf` | It is given and is in the future, allowing 60 seconds, or is not a whole number of seconds |
| Its parameters | It holds `request` or `request_uri`, or a parameter whose value is a list of anything but text |

`jti` is not remembered, and `exp` and `nbf` may be left out: an object may be sent again until it expires, as the same request could be. A client held to [FAPI 1.0 Advanced](#fapi-10-advanced) must give `exp`, `nbf`, `aud` and `scope`, `exp` and `nbf` within 60 minutes of each other and of now, and must sign its object with `PS256` or `ES256` (`scope` since [Decision 0103](../../decisions/0103-what-the-fapi-plans-asked-of-hodor.md)), and a client held to [FAPI 2.0 Message Signing](#fapi-20-message-signing) the same but `scope`, with any algorithm its profile accepts.

**The parameters inside win.** Once checked, the object's claims are the request. Text is read as it is; a number or a boolean as the text JSON writes it; an object, such as `claims`, as its JSON; a list as the parameter given once for each element, which only `resource` may be. `iss`, `aud`, `exp`, `nbf`, `iat` and `jti` are the object's own and not parameters. Of the parameters outside the object, only `client_id` is read, as RFC 9101 says: the others are ignored, a `redirect_uri` or a `state` included. OpenID Connect asks a client to repeat `response_type`, `client_id` and `scope` outside; when it does, they must have the values they have inside, the words of the response type and the scopes in any order, or the answer is `invalid_request`. `request` and `request_uri` together are `invalid_request`.

**Then every check of the endpoint applies** to the parameters read from the object, in the order of [checking the request](#checking-the-request): a redirect address in the object that is not one of the client's is answered with Hodor's own page, whatever the one outside says, and PKCE, the scopes and the resources are checked as for any request. The object itself is never kept: what waits while the person signs in is the checked request, as for every request.

**Where a refused object is answered.** An error goes only to one of the client's redirect addresses: to the `redirect_uri` outside the object when it is one, otherwise to the object's own when it is one, read without trusting anything else it says, each with the `state` given beside it. When neither is, the answer is Hodor's own page, `oauth.authorization_request_object_invalid`. The error is answered in the [response mode](#response-modes) named beside the redirect address it goes to, or the default of the response type named there; a client held to [FAPI 1.0 Advanced](#fapi-10-advanced) for which that is `code` with no mode is answered in `query.jwt`, as a refused reference is ([Decision 0103](../../decisions/0103-what-the-fapi-plans-asked-of-hodor.md)). A redirect address of the client is where its answers go in any case, so an error sent there tells nobody else anything.

### Encrypted request objects

Issue-152. A client may encrypt its request object to the tenant, so that the browser it passes through cannot read it ([OpenID Connect Core, section 6.1](https://openid.net/specs/openid-connect-core-1_0.html#RequestObject)): a signed object, or an unsigned one, encrypted to one of the tenant's [encryption keys](keys.md#encryption-keys), which the client finds in the tenant's published key set with `use` `enc`. It is read wherever a request object is: given by value, pushed, or [fetched at the client's address](#request-objects-at-a-clients-address).

- **An object of five parts is an encrypted one.** It is decrypted first, with [the tenant's keys](keys.md#decrypting-what-is-sent-to-a-tenant), before anything else is read of it, the client it names included; the object it holds is then checked exactly as a request object given in the clear, by every rule above, and must itself be of three parts.
- **The algorithms.** `RSA-OAEP-256` with the tenant's RSA key or `ECDH-ES` with its elliptic curve key, and any of the four content encryptions. Each key decrypts its own algorithm only.
- **A client's choice.** A client that names `request_object_encryption_alg` has every request object refused unless it is encrypted with that algorithm and with its `request_object_encryption_enc`, `A128CBC-HS256` unless named, as a client that names a signing algorithm has objects of any other refused. A client that names none may send its objects encrypted or not. The client may name `RSA-OAEP-256` or `ECDH-ES` and nothing else, otherwise `oauth.client_encryption_invalid`.
- **One answer for every failure.** An object that does not decrypt, whatever the reason, is refused with `invalid_request_object` and the description `the request object does not decrypt`: a tenant key it does not name, another tenant's key, an algorithm refused, a header member refused, a byte changed, all alike. Every failure after the header reads takes the same steps ([JSON Web Encryption](keys.md#json-web-encryption)).
- **The bounds.** The encrypted object is held to the 16 kibibytes of every request object, and so is what it holds.

### Pushed authorization requests

Issue-121. A client may push its request to Hodor first, over its own connection, and send the browser with nothing but a reference to it ([RFC 9126](https://www.rfc-editor.org/rfc/rfc9126)). The request then never travels through the browser, where it could be read or changed, and it is checked, with the client proven, before any browser is sent anywhere. How it is kept is [Decision 0045](../../decisions/0045-request-objects-and-pushed-requests.md): as the same pending request that waits while a person signs in.

**The endpoint** is at `/tenants/{slug}/oauth2/par` and answers `POST` with a form (`application/x-www-form-urlencoded`) only; any other method is answered `405`, and a body that is not a form is `invalid_request`. A parameter given more than once is `invalid_request`, but for `resource`, which an authorization request may name several times.

**The client proves who it is** exactly as at [the token endpoint](#how-a-client-proves-who-it-is): one method only, the one it was registered with, a JWT-SVID or an [identity forwarded by a proxy](#an-identity-forwarded-by-a-proxy) included, the same checks, and `invalid_client` with status `401`. A public client sends its `client_id` alone, which proves nothing, as RFC 9126 allows: its request is held to PKCE as at the authorization endpoint. An assertion's `aud` may also be the address of this endpoint, `{issuer}/oauth2/par`, besides the issuer and the token endpoint, as RFC 9126 asks. `client_id`, when the form gives it, must name the client that proved who it is.

**The rest of the form is the request**, read as the authorization endpoint reads its parameters, with a [request object](#request-objects) given as `request` when the client signs its request. `client_secret`, `client_assertion` and `client_assertion_type` prove who the client is and are not parameters of the request.

**Checked when pushed.** Every check of [checking the request](#checking-the-request) is made at once, in its order, for the client that proved who it is; a request object is checked first, as at the authorization endpoint. A failure is answered there, as JSON with `error` and `error_description`, never at a redirect address:

| Failure | `error` |
|---|---|
| The client may not use the authorization code | `unauthorized_client` |
| `redirect_uri` missing, given twice, or not one of the client's redirect addresses | `invalid_request` |
| The request object is refused | `invalid_request_object`, or `invalid_request` when what is outside contradicts it |
| A client held to [FAPI 2.0 Message Signing](#fapi-20-message-signing) sends no request object | `invalid_request` |
| `request_uri` is given: a pushed request cannot be a reference to another | `invalid_request` |
| `id_token_hint`, inside the request object when there is one, is not an ID token the tenant issued to this client, checked as at the authorization endpoint | `invalid_request` |
| Any other check of the authorization endpoint | The `error` the authorization endpoint would send to the redirect address: `invalid_request`, `unsupported_response_type`, `invalid_scope`, `invalid_target`, or, from Issue-197, `invalid_authorization_details` |
| A [DPoP](#dpop) proof in the `DPoP` header is refused, or names another key than the request's `dpop_jkt` | `invalid_dpop_proof` |

**A proof binds the code.** A pushed request that comes with a [DPoP](#dpop) proof, checked with `htu` the address of this endpoint, keeps its key's thumbprint as its `dpop_jkt`: the code it gives is redeemed only with a proof of that key (RFC 9449, section 10.1). The proof is checked once the client has proved who it is and before the request is.

Errors are answered with status `400`, `invalid_client` with `401` and `WWW-Authenticate` as at the token endpoint, and a failure of storage with `500` and `server_error`. The reason is in Hodor's logs only.

**The answer** is status `201`:

```json
{
  "request_uri": "urn:ietf:params:oauth:request_uri:2YotnFZFEjr1zCsicMWpAA2YotnFZFEjr1zCsicMWpA",
  "expires_in": 60
}
```

- **The reference** is `urn:ietf:params:oauth:request_uri:` followed by 32 random bytes in base64url without padding, 43 characters. It holds nothing of the request.
- **`expires_in`** is the life of the pushed request, in seconds: the tenant's, or at most 599 for a client held to the [FAPI 2.0 Security Profile](#security-profiles).
- **Caching:** the answer carries `Cache-Control: no-store` and `Pragma: no-cache`, as every answer of the endpoint does.

**Kept as a pending request.** The checked request is stored as a pending authorization request, in the table that holds those waiting while a person signs in, with the SHA-256 of its reference where those hold the hash of a browser's secret. The reference itself is stored nowhere, as a code is stored nowhere. It lives the tenant's [life of a pushed request](tenant.md#pushed-authorization-request-policy), 60 seconds unless the tenant sets 10 to 600. **A client has at most 5 waiting**: when it pushes a sixth, the oldest of its waiting requests is removed first, in the same transaction, so a client that pushes more than its browsers use only loses requests of its own.

#### Using the reference

The client sends the browser to the authorization endpoint with `client_id` and `request_uri`:

1. **The client** is looked up as for every request, only in the tenant the address names. An unknown or disabled client, or one that may not use the authorization code, gets Hodor's own page, `oauth.authorization_client_unknown`.
2. **The reference** is looked up by its hash, only in that tenant and only for that client, and **taken**: the one conditional change that finds it marks it taken, as a code is redeemed, so that of two requests with the same reference at the same moment exactly one has it. The pushed request is kept, taken, until its life ends and the cleanup job removes it, only so that a second use is answered where the first would have been (step 3). A reference taken past its life is gone as well. A reference used before, past its life, pushed by another client, pushed at another tenant, or that is not Hodor's shape at all is refused with `invalid_request_uri`; so is `request_uri` given twice. An address (`https://…`) is a [request object at the client's address](#request-objects-at-a-clients-address) instead. `request` beside `request_uri` is `invalid_request`.
3. **Where a refused reference is answered.** A reference used before, while its pushed request is still kept, is answered as the pushed request named: `invalid_request_uri` at its redirect address, with its `state`, in its response mode, JARM included, as a refusal of the pushed request itself would have been ([Decision 0103](../../decisions/0103-what-the-fapi-plans-asked-of-hodor.md)). Nothing else of it is used. For any other refused reference nothing of the request can be read: the error goes to the `redirect_uri` outside when it is one of the client's redirect addresses, with the `state` given beside it, in the [response mode](#response-modes) named beside it, as for a refused request object, and otherwise to Hodor's own page, `oauth.authorization_request_uri_invalid`. A client held to [FAPI 1.0 Advanced](#fapi-10-advanced) that names `code` outside and no mode is answered in `query.jwt`, since it is never answered with `code` in plain `query` ([Decision 0103](../../decisions/0103-what-the-fapi-plans-asked-of-hodor.md)).
4. **The pushed request is the request.** Of the parameters outside, only `client_id` is read, as for a request object. OpenID Connect asks a client to repeat `response_type` and `scope` outside; when it does, they must be the pushed request's own, the same response type, its words in any order, and the same scopes in any order, or the answer is `invalid_request` at the pushed request's redirect address, with its `state`, in its response mode. The others are ignored, `response_mode` and `id_token_hint` among them: the pushed request keeps its own [response mode](#response-modes), and the `sub` of its own hint, checked when it was pushed.
5. **Then the request goes on as any other**, from [whether the person must sign in](#whether-the-person-must-sign-in): the checks were made when it was pushed, against the same client. When the person must sign in, step up or be asked for consent, it is kept for the browser with the cookie as every request is, for the ten minutes of a sign-in from then.

The reference is used once whatever comes after it. A browser that presents it again, a reload included, is refused with `invalid_request_uri`, at the client's redirect address in the mode the pushed request named; the client pushes the request again.

#### Requiring pushed requests

A client whose `require_pushed_authorization_requests` is `true` must push every request, and so must a client held to the [FAPI 2.0 Security Profile](#security-profiles), but not one held to [FAPI 1.0 Advanced](#fapi-10-advanced), and every client of a tenant whose [policy](tenant.md#pushed-authorization-request-policy) requires it: the tenant's requirement holds for every client, and a client can be held to it on a tenant that does not require it. A request to the authorization endpoint without a pushed reference from such a client, a request object by value included, is refused with `invalid_request` and the description `this client must push its authorization requests`, at the redirect address once the client and the address are trusted, as every other check.

**Discovery** names the endpoint as `pushed_authorization_request_endpoint`, and the tenant's requirement as `require_pushed_authorization_requests`. A client's own requirement is said only through its settings.

**The cleanup job** removes a pushed request that was never used once its life is over, with the requests kept for browsers ([the cleanup](../../operations/deployment.md#cleanup)).

### Request objects at a client's address

Issue-122. A client may also keep its request object at an address of its own and send the browser with `client_id` and that address as `request_uri` ([OpenID Connect Core, section 6.2](https://openid.net/specs/openid-connect-core-1_0.html#RequestUriParameter), and [RFC 9101, section 5.2](https://www.rfc-editor.org/rfc/rfc9101#section-5.2)). Hodor fetches it then, once for that request, and reads what it fetched exactly as a request object given by value. Fetching an address a request names is a way to make Hodor call somewhere it should not, so it is fetched only at an address the client registered ([request object addresses](#request-object-addresses)), through the guarded outbound client, and nothing is fetched before every check that does not need the content has passed. How it is decided is [Decision 0045](../../decisions/0045-request-objects-and-pushed-requests.md).

**What is an address.** A `request_uri` that starts with `https://`, or with `http://` for a host of the development exception, is an address; Hodor's own references start with `urn:ietf:params:oauth:request_uri:`, and anything else is `invalid_request_uri`.

**The checks**, in this order; the first that fails decides the answer:

1. **The client** is looked up as for every request, only in the tenant the address names; an unknown or disabled client, or one that may not use the authorization code, gets Hodor's own page, `oauth.authorization_client_unknown`, and nothing is fetched.
2. **`request` beside `request_uri`** is `invalid_request`, and nothing is fetched.
3. **A client that must push its requests**, by its own setting or its tenant's, is refused with `invalid_request` and the description `this client must push its authorization requests`, and nothing is fetched: an address of the client's is not a pushed request.
4. **The address must be registered.** It is at most 2000 characters of printable ASCII without spaces, and its part before `#` starts, character for character, with one of the client's request object addresses. Otherwise it is `invalid_request_uri`, and **nothing is fetched**. A client with no request object addresses has every address refused.
5. **The destination**, through the `DestinationCheck` port, as when it was registered: an address that may not be called now, a name that resolves to a private network included, is `invalid_request_uri`, and nothing is fetched.
6. **The fetch**: `GET` of the address without its fragment, through the guarded outbound client, with `accept: application/oauth-authz-req+jwt, application/jwt`. **5 seconds at most, 16 kibibytes at most, no redirect followed.** No answer in time, a refused destination on the resolution the client connects with, a status other than 200 to 299 (a redirect included), or more than 16 kibibytes is `invalid_request_uri`.
7. **The fragment is not read.** OpenID Connect Core, section 6.2, lets a client write after `#` the SHA-256 of the content, or any value that changes when the content does, so that a provider that keeps what it fetched knows to fetch again. Hodor keeps nothing, so the fragment is never compared with anything ([Decision 0091](../../decisions/0091-registered-keys-without-a-kid-and-request-object-addresses-with-a-hash.md)); until Issue-137 it had to be the hash of the content.
8. **The content is the request object.** It must be text in UTF-8; spaces and line ends around it are ignored. It is then checked as [a request object given by value](#request-objects), with every check and answer there, `invalid_request_object` among them, and with the client's keys, those [at its key set address](#keys-at-the-clients-address) included, and its parameters are the request, every check of the endpoint applying to them. Of the parameters outside, only `client_id` is read; `response_type` and `scope` repeated outside must say what the object says.

**Where a refusal is answered.** Until the content is read, a refusal goes to the `redirect_uri` outside when it is one of the client's redirect addresses, with the `state` given beside it, in the [response mode](#response-modes) named beside it, and otherwise to Hodor's own page, `oauth.authorization_request_uri_invalid`, as for a pushed reference. Once it is read, a refused object is answered as one given by value: at the `redirect_uri` outside, or at the object's own, or on Hodor's own page. No description repeats the address, what it resolved to or what it answered.

**Nothing is kept.** What was fetched is never cached and never stored: the next request with the same address fetches it again, and what waits while the person signs in is the checked request, as for every request. The fetch is made outside any transaction of the database.

**The pushed request endpoint** still refuses `request_uri`, an address included: a pushed request cannot name another.

### Whether the person must sign in

A checked request needs a person signed in to the tenant. The session cookie of the browser is looked up as for every route of the tenant, and the request decides whether that session is enough:

| Situation | What happens |
|---|---|
| No valid session, or `prompt` holds `login` or `select_account` | The person signs in, then the request goes on. With `prompt=none`, error `login_required` instead |
| `prompt` holds `create` | The person is sent to [register](#registering-for-an-application) instead of to sign in, then the request goes on |
| A valid session of a person other than the one `id_token_hint` names | As without a session: the person signs in, then the request goes on; with `prompt=none`, error `login_required`, described as the person signed in not being the one the hint names |
| A valid session of another person than the `sub` the request asks for with a value through [`claims`](#the-claims-parameter) | The same as no session: the person signs in, or with `prompt=none` error `login_required` |
| A valid session that is [enough](#assurance-and-step-up) for the request | [Consent](#when-a-person-is-asked) is decided; when nobody needs to be asked, a code is issued at once |
| A valid session that is not enough: too old for `max_age`, or below the level asked for | A [step-up](#assurance-and-step-up) asks the person for what the session lacks, then the request goes on. With `prompt=none`, error `login_required` instead |
| A valid session that is not enough, and the person cannot reach the level asked for with the factors they have | Error `unmet_authentication_requirements` at the redirect address ([OpenID Connect Unmet Authentication Requirements](https://openid.net/specs/openid-connect-unmet-authentication-requirements-1_0.html)) |

`select_account` is treated as `login`: a browser holds one session per tenant, so the only way to choose another account is to sign in as it. `consent` asks the person for [consent](#consent) again.

**Whether the session is the hint's person.** The session's person is named as the hint's client knows them, by the user identifier or, for a pairwise client, by the pairwise identifier of its sector, and compared with the hint's `sub`. Only the person is compared, not the session: OpenID Connect asks whether "the End-User identified by the ID Token is logged in", and an application's ID token may come from a session that has since been replaced by a new sign-in of the same person.

### Assurance and step-up

An application asks how strongly the person must have proved who they are with `acr_values`, a list of the [assurance levels](tenant.md#assurance-levels) of the tenant, separated by spaces, and how recently with `max_age`. An `acr` asked through [the `claims` parameter](#the-claims-parameter) as essential, with its `values`, is read exactly as `acr_values` is.

**The level asked for.** The names of `acr_values` that are not levels of this tenant are ignored; a request that names none of its levels asks for no level. Of the levels it names, the weakest is what the request asks for: OpenID Connect lists the values the client accepts in order of preference, and any of them is acceptable, so the weakest is enough and a stronger one is more than enough. Hodor treats the request as one that must be met: a session below it is stepped up, and a person who cannot reach it gets `unmet_authentication_requirements` rather than a token with less.

**The methods that count.** Without `max_age`, every method of the session counts. With it, only the methods proven within `max_age` seconds count ([the session context](session.md#the-facts-a-session-carries)): a method proven earlier is stale, as if it had not been proven. When the request was kept while the person signed in or stepped up, a method proven after the request arrived was proven for it and counts whatever `max_age` says, so that `max_age=0` is met by the sign-in it asks for.

**When a session is enough.** It is enough when at least one of its methods counts, and the [assurance](authentication.md#what-a-sign-in-must-reach) that the methods that count amount to reaches the requirement of the level asked for, if any. The authentication context says what the methods amount to.

**The step-up.** When the session is not enough, the authorization endpoint asks the authentication context to start a [step-up](authentication.md#step-up) of the session, carrying the methods that count and demanding the requirement of the level asked for. Only what is missing is asked:

| Session | Request | The person is asked for |
|---|---|---|
| A password | `acr_values` of a multi-factor level | Their security key, or the code of their application |
| A password and a code of the application | `acr_values` of a phishing-resistant level | Their security key, or a passkey through it |
| A password and a code of the application | `acr_values` of a phishing-resistant level, and they have no security key | Nothing: `unmet_authentication_requirements` |
| A password proven two hours ago and a security key a minute ago | `max_age=600` | Their password, since the key alone is one factor and the password is stale |
| A password proven two hours ago | `max_age=600` | Their password. The identifier is not asked again: to sign in as someone else, the application sends `prompt=login` |

The authorization endpoint starts the step-up itself, keeps the request pending as for a sign-in, gives the browser the sign-in cookie of the step-up, and sends it to the sign-in page, which shows the step the step-up waits for. When the step-up completes, the session is raised, with a new token, and the request goes on.

**What the code says.** A code issued for a session carries only the methods that count, the time of the latest of them as when the person signed in, and the name of the strongest level of the tenant they reach, the `acr` of its tokens. A sign-in that reaches no level of the tenant has no `acr`. A token never names a level the methods it carries did not reach.

### Signing in and coming back

When the person must sign in, the request is kept and the browser is sent to the hosted pages.

1. The checked request is stored as a **pending authorization request**, for ten minutes, the life of a sign-in. It is bound to the browser exactly as a sign-in is: Hodor makes a random secret of 256 bits, stores only its SHA-256 hash with the request, and gives the browser the request's identifier and the secret in a cookie.
2. The browser is redirected to `/tenants/{slug}/account/sign-in?continue=authorization`. That address tells the sign-in page to start a sign-in even when the browser is signed in already, since the request asked for a new one.
3. The person signs in with any way the tenant offers, an identity provider included. When the sign-in completes, the interaction interface sees the cookie and adds `"continue": "/tenants/{slug}/oauth2/authorize/resume"` to its answer ([the interaction interface](../../api/interaction-api.md#what-a-sign-in-response-looks-like)). The page goes there instead of to the account page.
4. `GET /tenants/{slug}/oauth2/authorize/resume` reads the cookie, takes the pending request, which can therefore be resumed once, and removes the cookie. Without the cookie, with a wrong secret or after ten minutes, it answers with Hodor's own error page, `oauth.authorization_request_not_found`.
5. The session is checked again against the request. A request that asked for a new sign-in (`prompt=login`, `select_account` or `create`) needs a session that signed in after the request arrived; otherwise the answer is `access_denied` at the redirect address, because the person did not sign in again. A request with `id_token_hint` needs the session's person to be the one the hint names; otherwise the answer is `login_required`, as OpenID Connect suggests for a hint whose person is not signed in. A request that asked for a `sub` with a value through [`claims`](#the-claims-parameter) needs the person signed in to be the one it names; otherwise the answer is `access_denied`. Then the session must be [enough](#assurance-and-step-up): when it is, [consent](#when-a-person-is-asked) is decided and, when nobody needs to be asked, a code is issued. When it is not, after a new sign-in that did not reach the level asked for, a step-up is started as when the request arrived, and the request is kept again; when the person cannot reach the level, the answer is `unmet_authentication_requirements`. A step-up demands the level, so its completion is always enough, and the request does not go round twice.

The cookie:

| Attribute | Value | Why |
|---|---|---|
| Name | `__Secure-hodor_authorization` | |
| Value | The pending request's identifier and its secret | |
| `HttpOnly`, `Secure` | Yes | As for the other cookies |
| `SameSite` | `Strict` | It is only ever needed by requests Hodor's own pages make |
| `Path` | `/tenants/{slug}` | Sent to the interaction interface, which adds `continue`, and to the resume address |
| `Max-Age` | 600 seconds | |

A browser has one pending authorization request per tenant at a time: a new one replaces the cookie of the one before, which then cannot be resumed.

### Registering for an application

Issue-125. A client sends `prompt=create` when the person it sends has no account yet and should see the page that makes one rather than the sign-in page ([Initiating User Registration via OpenID Connect](https://openid.net/specs/openid-connect-prompt-create-1_0.html)). Hodor offers the value in a tenant whose [registration policy](tenant.md#registration-policy) is open, and names it in that tenant's [discovery](#discovery) only.

- **In a tenant open to registration**, the request is checked and kept as for a sign-in, and the browser is sent to `/tenants/{slug}/account/register?continue=authorization`, with `ui_locales` when the request had it, instead of to the sign-in page. The person registers as they would from the sign-in page ([registration](authentication.md#registration)): a link by email, a password chosen on the page it opens, and a sign-in with it. That sign-in, in the browser that holds the request's cookie and within its ten minutes, goes on to the request as every sign-in does. A person who has an account already may follow the page's link to sign in instead; the specification leaves that choice to the provider.
- **`create` counts as asking for a new sign-in**: the request goes on only with a session that signed in after it arrived, so a browser signed in already is not taken for the account just made. With `none`, `create` is refused, as `none` with any other value is. With `consent`, the person is asked for consent after the sign-in.
- **In a tenant closed to registration**, the value is not supported, and the answer is `invalid_request` at the redirect address, whose description names `prompt=create` ([section 4.1](https://openid.net/specs/openid-connect-prompt-create-1_0.html#section-4.1)). Hodor does not show the sign-in page instead, so a client learns at once that the tenant will not make the account.
- **The client learns of a new account only from the code**: the specification forbids a client to assume an account was made without a successful answer, and Hodor tells it nothing else. Whether the person registered or signed in to an account they had is not said.

### The organization of a sign-in

Issue-89. A client whose customers are [organizations](identity.md#organizations) of the tenant names the one a person signs in for with `organization`, the organization's identifier. The tokens then carry it as `org_id`, and a resource server, or the [Authorization API](../../api/api-spec.md), counts the roles the person holds in that organization ([Decision 0005](../../decisions/0005-tenant-and-organization.md)).

- **The person must be a member.** Whether they are is decided once they are signed in and the session is enough, before consent is asked and before any code is made. A person who is not a member, and an organization the tenant does not have, are answered alike, at the redirect address, with `access_denied` and the description `the person is not a member of the organization`, so that a request does not tell which organizations exist. With `prompt=none` the answer is the same.
- **The grant keeps it.** Every access token and ID token issued from the grant carries the same `org_id`, the refreshed ones included. A person who signs in for another organization makes another grant.
- **A person who leaves the organization stops getting tokens for it.** Each refresh checks the membership again, and is refused with `invalid_grant` once it has ended ([refresh tokens](#refresh-tokens)). An access token already issued lives on until it expires, as with every other change: its lifetime is short.
- **Without `organization`** the tokens carry no `org_id`, and only roles that are not scoped to an organization count.

Hodor does not ask the person which organization they mean: the client names it, from its own address or from what the person chose in it. A page where a person chooses among their organizations is [not built yet](#not-built-yet).

### The authorization code

When the person is signed in and the session is enough, a **grant** and, for a type that returns one, an **authorization code** are made. Every type but `none` makes the grant; [response types and modes](#response-types-and-modes) says what each one answers.

- **The grant** records that this person let this client act for them, with the scopes and audiences of the request, the session it was made in, the [organization](#the-organization-of-a-sign-in) the request named, if any, and the claims asked through [`claims`](#the-claims-parameter) that a consented scope covers, for the ID token and for UserInfo. It is what the refresh tokens of Issue-57 belong to, and it can be revoked; revoking it ends whatever was issued from it.
- **The code** is 32 random bytes from the operating system, written as base64url without padding. Hodor keeps only its SHA-256 hash ([Decision 0004](../../decisions/0004-token-formats.md)), with the grant, the client, the redirect address, the code challenge, the scopes, the audiences, the `nonce`, the session, the user, when they signed in, with which methods and the `acr` they reached ([what the code says](#assurance-and-step-up)). It lives **60 seconds**.
- The answer goes to the redirect address with `code`, `state` when the request had one, and `iss`, in the request's [response mode](#response-modes): by default the browser is redirected with them added to the address's query, after its own.

Every answer of the endpoint, a redirect and the page of `form_post` included, carries `Cache-Control: no-store`, so that no code, token or error is kept by a cache.

### Response types and modes

Issues 127 and 128. What comes back through the browser is what the request's `response_type` asks for, among the [response types of the client](#response-types-of-a-client) ([OAuth 2.0 Multiple Response Type Encoding Practices](https://openid.net/specs/oauth-v2-multiple-response-types-1_0.html), [OpenID Connect Core, sections 3.2 and 3.3](https://openid.net/specs/openid-connect-core-1_0.html#ImplicitFlowAuth)):

| `response_type` | Made | The answer | Default mode |
|---|---|---|---|
| `code` | A grant and a code | `code`, `state`, `iss` | `query` |
| `id_token` | A grant, and an [ID token](#the-id-token-through-the-browser) | `id_token`, `state`, `iss` | `fragment` |
| `code id_token` | A grant, a code, and an ID token that names the code | `code`, `id_token`, `state`, `iss` | `fragment` |
| `none` | Nothing | `state`, `iss` | `query` |
| `token` | A grant, and an [access token](#the-access-token-through-the-browser) | `access_token`, `token_type`, `expires_in`, `scope`, `state`, `iss` | `fragment` |
| `id_token token` | A grant, an access token, and an ID token that names it | `access_token`, `token_type`, `expires_in`, `scope`, `id_token`, `state`, `iss` | `fragment` |
| `code token` | A grant, a code and an access token | `code`, `access_token`, `token_type`, `expires_in`, `scope`, `state`, `iss` | `fragment` |
| `code id_token token` | A grant, a code, an access token, and an ID token that names both | `code`, `access_token`, `token_type`, `expires_in`, `scope`, `id_token`, `state`, `iss` | `fragment` |

The last four are only for a [marked client](#the-mark-for-access-tokens-through-the-browser). `state` is in the answer only when the request had it. The person signs in, steps up and is asked for [consent](#consent) as for any request, whatever the type: an ID token says who signed in no less than a code does.

**The grant of an ID token.** `id_token` issues no code and no access token, and makes a grant all the same: it records that the person let the client know who they are, in that session, so that [back-channel logout](#back-channel-logout) tells the client when the session ends, as for a code. Nothing is ever issued from it at the token endpoint. `none` makes no grant: nothing is issued, and nobody is signed in to the client.

The parameters reach the redirect address in the request's [response mode](#response-modes): the fragment by default for a type that returns an ID token or an access token, never the query.

**A code of `code token` and `code id_token token`** is redeemed as any code is, and the token endpoint answers it as it answers any code, with a refresh token for a client that has the grant and asked for `offline_access`. No refresh token ever comes through the browser.

**A code of `code id_token`** is redeemed at the token endpoint as any code is ([redeeming a code](#redeeming-a-code)), with its PKCE, and the token endpoint's ID token for it carries the same `iss`, `sub` and `nonce` as the one that came through the browser.

### Response modes

Issue-129, with the fragment of Issue-127. The **response mode** says how the answer reaches the client's redirect address ([OAuth 2.0 Multiple Response Type Encoding Practices](https://openid.net/specs/oauth-v2-multiple-response-types-1_0.html#ResponseModes)). A request names it with `response_mode`; a request that names none is answered in the default mode of its [response type](#response-types-and-modes): the query for `code` and `none`, the fragment for every other type. A mode is not registered: every client may use every mode Hodor offers, and only the response type limits it ([Decision 0046](../../decisions/0046-responses-through-the-browser.md)).

| Mode | How the answer arrives |
|---|---|
| `query` | The browser is redirected, status `302`, to the redirect address with the parameters added to its query, after the address's own |
| `fragment` | The browser is redirected, status `302`, to the redirect address with the parameters in its fragment, written as a form is (`application/x-www-form-urlencoded`). A redirect address never has a fragment of its own ([redirect addresses](#redirect-addresses)), so the answer's is the only one |
| `form_post` | The browser is given [a page of Hodor's](#the-page-of-form_post) that posts the parameters to the redirect address as a form ([OAuth 2.0 Form Post Response Mode](https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html)) |
| `query.jwt`, `fragment.jwt`, `form_post.jwt` | As `query`, `fragment` and `form_post`, with a single parameter, `response`: a [signed answer](#signed-answers) that holds every parameter of the answer ([JWT Secured Authorization Response Mode for OAuth 2.0](https://openid.net/specs/oauth-v2-jarm.html), JARM) |
| `jwt` | The default mode of JARM for the response type: `query.jwt` for `code` and `none`, `fragment.jwt` for every other type. Read as that mode when the request is checked |

- **The response type decides which modes it allows.** `code` and `none` allow every mode. A type that returns an ID token allows `fragment`, `form_post`, `fragment.jwt`, `form_post.jwt` and `jwt`, and is never answered in the query, as Multiple Response Type Encoding Practices says: a token in a query reaches the server's logs and the `Referer` of the next page, while a fragment does not leave the browser. `query` asked for it is refused with `invalid_request`, answered in the fragment, and `query.jwt` likewise, answered in `fragment.jwt`: JARM allows a token in the query only when the answer is encrypted, which Hodor does not do yet (Issue-152). A type that returns an access token keeps the same rule.
- **Any other mode is refused**, `invalid_request`.
- **The mode is chosen once**, when the request is checked, and kept with it: a request kept while the person signs in, steps up or is asked for consent is answered in its mode when the browser comes back. `jwt` is kept as the mode it was read as. A request kept before modes existed reads as the query.
- **An error comes in the mode the answer would have had**, as Form Post asks of a server that offers it: the mode the request names, when Hodor offers it and the response type allows it; otherwise the default of the response type; and the query when the response type cannot be read either. A refused [request object](#request-objects) is answered in the mode named beside the redirect address it is answered at, outside the object or inside it. A refused [pushed reference](#using-the-reference) is answered in the mode named outside, beside the `redirect_uri`; once a pushed request is taken, its own mode is the one. An error answered with Hodor's own page, before the redirect address is trusted, is never sent to the client in any mode. In a mode of JARM the error is signed as an answer is.
- **The parameters are the same in every mode**: those the [response type](#response-types-and-modes) answers with, `code`, `access_token`, `token_type`, `expires_in`, `scope`, `id_token`, `state` when the request had one, and `iss`; or `error`, `error_description`, `state` and `iss`. In a tenant that turns [session management](#session-management) on, an answer to a request of OpenID Connect also carries `session_state`, last. In a mode of JARM they are the claims of the [signed answer](#signed-answers), and `response` alone reaches the redirect address.

#### The page of `form_post`

The page posts the answer to the redirect address and does nothing else:

- **One form**, `method="post"`, whose `action` is the redirect address of the checked request exactly as registered, its own query included, and one hidden field for each parameter of the answer, named and valued as the parameter. There is no other field: the parameters arrive at the client as the body of the post, `application/x-www-form-urlencoded`, and nothing else does.
- **Every name and value is escaped**: `&`, `<`, `>`, `"` and `'` are written as character references, the redirect address too, so that nothing in a value, `state` included, can end the attribute or add markup.
- **One script of one line**, `document.forms[0].submit();`, sends the form as the page loads. For a browser that runs no script, the form holds a sentence, "If you are not taken back to the application, continue.", and a **button** that sends the same form. They are not inside `noscript`, so that a person whose browser stopped the script for any reason can still go on; a browser that runs it leaves the page before they matter. The button has no name, so it adds nothing to what is posted.
- **It loads nothing**: no style, image, font or other script, and nothing of another origin. Its words are in English, as Hodor's other pages of the endpoint are.

It is answered with status `200`, `Content-Type: text/html; charset=utf-8`, and these headers:

| Header | Value | Why |
|---|---|---|
| `Content-Security-Policy` | `default-src 'none'; script-src 'sha256-…'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'`, where `sha256-…` is the base64 of the SHA-256 of the script | Only that script runs, inline or not; nothing loads; the page cannot be framed, which would let another site make the person post it |
| `Cache-Control` | `no-store` | The answer is used once: neither a cache nor the browser's history may keep the code or the ID token, as Form Post requires |
| `Pragma` | `no-cache` | The same, for caches of HTTP/1.0, as the specification's example shows |
| `Referrer-Policy` | `no-referrer` | The post carries no `Referer`, which would otherwise be the address of the authorization endpoint with the request in its query |

The other security headers of every answer of Hodor, `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff` among them, are added as for any page.

**Why the policy has no `form-action`.** `form-action` names where a form may post, but browsers check it again at every redirect that follows the post, so a client whose redirect address answers the post by sending the browser to another of its own origins would be refused. The form's only target is the checked redirect address, written by Hodor, and the page holds no markup but Hodor's own, so there is no other form to keep from posting.

**The client's cookies.** The post is a navigation from Hodor's origin to the client's, made by a form: a browser sends with it only the client's cookies marked `SameSite=None`. A client that keeps what it needs to finish the sign-in in a cookie marked `Lax` or `Strict` does not get it at its redirect address, and must keep it otherwise, as `state` lets it.

#### Signed answers

Issue-148. In the four modes of [JWT Secured Authorization Response Mode for OAuth 2.0](https://openid.net/specs/oauth-v2-jarm.html) (JARM) the answer is one JSON Web Token signed by the tenant, which the client checks against the tenant's key set before it reads anything in it ([Decision 0093](../../decisions/0093-signed-authorization-responses.md)):

| Part | Value |
|---|---|
| Header | `alg`, the client's authorization response algorithm, and `kid`, the key that signed it. No `typ`: JARM names none |
| `iss` | The tenant's issuer, which is the `iss` parameter of the other modes ([RFC 9207, section 2.4](https://www.rfc-editor.org/rfc/rfc9207#section-2.4)) |
| `aud` | The client's identifier, as a string |
| `exp` | Five minutes after the answer is signed, within the ten minutes JARM recommends |
| The parameters of the answer | Those the [response type](#response-types-and-modes) answers with, `code`, `access_token`, `token_type`, `expires_in`, `scope`, `id_token` and `state`; or `error`, `error_description` and `state`. Each is a string, as it would be in an address, `expires_in` included |

- **Signed with the tenant's active key of the client's authorization response algorithm**, `authorization_signed_response_alg` ([clients](#clients)), by the [keys context](keys.md). A tenant without a key of that algorithm gets one at once, as for an ID token, and the key is in the tenant's key set.
- **An error is signed as an answer is**, in the mode the answer would have had ([response modes](#response-modes)): a client never has to read an unsigned error in a mode of JARM.
- **The token is the only parameter**, `response`: in the query of the redirect address, after its own; in its fragment; or as the one hidden field of [the page of `form_post`](#the-page-of-form_post), with the same policy and headers.
- **Never unsigned in place of signed.** When the answer cannot be signed, because the tenant has no key of the algorithm and none can be made, the client is gone, or the client's [security profile](#security-profiles) does not accept its algorithm, nothing is sent to the client: Hodor answers with its own page, `oauth.authorization_response_unsigned`, and its logs name the reason.
- **Encrypted for a client that asks for it.** A client that chose `authorization_encrypted_response_alg`, and `authorization_encrypted_response_enc` or `A128CBC-HS256`, gets the signed token nested in a JSON Web Encryption to a key of its own, `cty` `JWT`, as JARM, section 2.2, says: signed first, then encrypted, and still the one parameter `response` ([encrypted answers](#encrypted-answers), Issue-152). When it cannot be encrypted, because no key of the client fits, nothing is sent to the client either: Hodor's own page, `oauth.authorization_response_unsigned`, its logs naming the reason. Never signed alone in place of encrypted.
- **`query.jwt` is refused for a type that returns a token, encrypted or not.** JARM allows it when the answer is encrypted; Hodor does not, so that no token ever sits in an address, which a browser keeps in its history and sends on in `Referer` ([Decision 0096](../../decisions/0096-json-web-encryption-as-built.md)).

### The ID token through the browser

Issue-127. The ID token of `id_token`, `code id_token`, `id_token token` and `code id_token token` is signed when the answer is made, by the [keys context](keys.md) with the tenant's active key of the client's [ID token algorithm](#the-id-token), and lives the client's ID token lifetime. It is the ID token of the token endpoint, with these differences:

| Claim | In the ID token through the browser |
|---|---|
| `iss`, `sub`, `aud`, `iat`, `exp`, `auth_time`, `acr`, `amr`, `org_id`, `sid` | As in [the ID token](#the-id-token): `sub` and `sid` pairwise for a [pairwise client](#pairwise-subject-identifiers), `auth_time`, `acr` and `amr` those of the sign-in the answer was made for |
| `nonce` | Always: the request had to send one ([checking the request](#checking-the-request)). An ID token through the browser without `nonce` is never issued |
| `c_hash` | With `code id_token` and `code id_token token`: the base64url of the left half of the hash of the code, so that the client can tell the code came with the ID token ([section 3.3.2.11](https://openid.net/specs/openid-connect-core-1_0.html#HybridIDToken)) |
| `at_hash` | With `id_token token` and `code id_token token`: the base64url of the left half of the hash of the [access token through the browser](#the-access-token-through-the-browser), computed as at the token endpoint |
| `s_hash` | When the request had `state`: the base64url of the left half of the hash of `state` ([FAPI 1.0 Advanced, section 5.2.2.1](https://openid.net/specs/openid-financial-api-part-2-1_0.html)), so that a client can tell the `state` it reads is the one it sent ([Decision 0072](../../decisions/0072-the-state-hash-and-the-response-types-of-a-client.md)) |

The hash of each is the one the client's [ID token algorithm](#the-id-token) names, as for `at_hash` at the token endpoint: SHA-256 for `ES256`, `RS256` and `PS256`, whose left half is the first 16 of its 32 bytes, and SHA-512 for `EdDSA` on Ed25519, whose left half is the first 32 of its 64 bytes. Each hash is taken over the ASCII of the value exactly as it is sent.

**The person's claims.** With `id_token` no access token is issued, so there is no UserInfo to read: the claims of the request's scopes `profile`, `email`, `address` and `phone` are in the ID token, as [OpenID Connect Core, section 5.4](https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims) says, with the same names and values UserInfo gives them. With every other type an access token comes, through the browser or from the token endpoint, so they are read at UserInfo, as for `code`. In both, the claims asked for the ID token through [the `claims` parameter](#the-claims-parameter) that a consented scope covers are added, and the claims of the client's [claim mappers](#claim-mappers) that name the ID token come last. The claims of the scopes and those asked share the bound of 4096 bytes of [the `claims` parameter](#the-claims-parameter): the mappers' count first, then each claim in the fixed order of that section's table, one that would cross the bound left out whole. `groups` stays out of the ID token, as it always does ([the `groups` claim](#the-groups-claim)).

### The access token through the browser

Issue-128. The access token of `token`, `id_token token`, `code token` and `code id_token token` is signed when the answer is made, for a [marked client](#the-mark-for-access-tokens-through-the-browser) alone ([Decision 0083](../../decisions/0083-the-mark-for-access-tokens-through-the-browser.md)). It is [the access token](#the-access-token) of the token endpoint, for the person who signed in and the grant the answer made, with these differences:

| Part | In the access token through the browser |
|---|---|
| `scope` | The scopes of the request but `offline_access`. A request for such a type may ask only for `openid`, `profile`, `email`, `address`, `phone`, `offline_access` and the scopes of the mark ([checking the request](#checking-the-request)), so the token never carries a scope, nor names the audience of a resource server, that the mark does not allow |
| `aud` | The resource servers of the request, and the issuer when the scopes hold `openid`, as for a code |
| `exp` | When it was issued, plus the client's access token lifetime or **five minutes**, whichever is shorter |
| `cnf` | Never: a marked client never asks for certificate-bound access tokens, and the browser brings no certificate of the client |

The other claims are those of a code's access token: `sub` pairwise for a pairwise client, `auth_time`, `acr` and `amr` of the sign-in, `org_id`, `groups` with that scope, and the claims of the client's [claim mappers](#claim-mappers) that name the access token.

- **The answer** holds `access_token`, `token_type` `Bearer`, `expires_in`, the seconds it lives, and `scope`, always written since it may differ from what was asked ([RFC 6749, section 4.2.2](https://www.rfc-editor.org/rfc/rfc6749#section-4.2.2)).
- **It is recorded** in [the register of access tokens](#the-register-of-access-tokens) with its grant, so that revoking the grant ends it as it ends any token issued from it, and with `oauth.browser_access_token_issued`.
- **Never with a refresh token.** The authorization endpoint issues none, and the code of `code token` and `code id_token token` is answered at the token endpoint as any code is.
- **Checked against the client again when it is made.** A request kept while the person signs in or is asked for consent is answered `unauthorized_client` if the client lost its mark or the type since, and `invalid_scope` if the mark no longer allows one of its scopes; nothing is issued, and the grant the answer would have made is not made.
- **Without the tenant's keys**, as for an ID token through the browser, the request is answered `server_error`.

### Redeeming a code

The token endpoint (Issue-56) redeems a code. The rules are the context's, so that the token endpoint only translates them:

- the code is found by the hash of what was presented; an unknown code, a code of another tenant and a code past its 60 seconds are all refused alike;
- it must be presented by the client it was issued to, with the same redirect address;
- with a code challenge, the verifier must be 43 to 128 characters of `A`–`Z`, `a`–`z`, `0`–`9`, `-`, `.`, `_` and `~`, and the base64url of its SHA-256 must equal the challenge; without one, a verifier is refused, so that a client cannot be made to skip PKCE by an attacker who removed the challenge ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1));
- **a code is redeemed once.** Marking it redeemed is one conditional change in storage, so two redemptions at the same moment cannot both win. **A second redemption, by anyone, revokes the grant**, and with it everything issued from it ([RFC 6749, section 4.1.2](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2)).

A refusal of any kind is one answer to the client, `invalid_grant`; the reason is in Hodor's own logs and events only.

### Revoking every grant of a person

When a person is deprovisioned, every active grant of theirs, for every client, is revoked with the reason `deprovisioned`, in the caller's unit of work; when an administrator suspends or removes them, with `user_suspended` or `user_removed` ([removing and suspending a person](identity.md#removing-and-suspending-a-person)). Whatever was issued from them goes with them: a refresh of their families is refused, and their access tokens are no longer in force.

### Events

| Event type | When |
|---|---|
| `oauth.authorization_code_issued` | A code was issued; carries the client, the grant and the user, never the code or its hash |
| `oauth.id_token_issued` | An ID token was issued through the browser, with any type that returns one; carries the client, the grant and the user, never the token. Recorded with the grant, in its unit of work |
| `oauth.browser_access_token_issued` | An [access token was issued through the browser](#the-access-token-through-the-browser); carries the client, the grant, the user, the token's identifier and when it expires, never the token |
| `oauth.grant_revoked` | A grant was revoked; carries the grant, the client and the reason, such as `code_reused`, `consent_withdrawn` or `deprovisioned` |

### Ports

| Port | Purpose |
|---|---|
| `AuthorizationRequestStore` | Store a pending authorization request; load one by its identifier; remove it only if it is still there, so that it is resumed once. Store a pushed request, removing the oldest of its client's beyond the newest five; take a pushed request by the hash of its reference, for its client, only if it is still there, so that it is used once |
| `GrantStore` | Store a grant; load one; store its revocation; list a person's active grants, for one client or for all |
| `AuthorizationCodeStore` | Store a code; find one by its hash; mark it redeemed only if it was not |
| `PersonMemberships` | Whether the person is a member of an organization, and the person's effective groups. The server implements it over the identity context |
| `SignatureVerifier` | Checks the signature of a [request object](#request-objects) and of an `id_token_hint`, from the kernel |
| `KeyService` | The tenant's published keys, to check an `id_token_hint`; given with `with_id_token_hints`. Without it, a request with a hint is refused with `invalid_request`, never answered as if it had none |
| `JsonWebEncryption` (kernel) | Reads an encrypted request object or `id_token_hint`, which `KeyService` decrypts; given with `with_encryption`. Without it, both are refused as ones that do not decrypt |
| `PairwiseSubjects` | Names the session's person as a pairwise client knows them, to compare with the hint's `sub`; given with `with_pairwise_subjects`. Without it, the hint of a pairwise client never matches, and the person signs in |
| `DestinationCheck`, `HttpClient` (kernel) | Check and fetch a [request object at a client's address](#request-objects-at-a-clients-address); the guarded client, limited to 16 kibibytes. Without them, an address is answered `request_uri_not_supported` |
| `ClientKeySets` | The keys [at a client's address](#keys-at-the-clients-address), fetched through the guarded client's `HttpClient` and kept; given with `with_client_key_sets`, one for the server, shared with the token endpoint. Without it, a client with an address has no keys, and its signed request objects are refused |
| `JsonWebEncryption` (kernel), `KeyService` | Decrypt an [encrypted request object](#encrypted-request-objects) with the tenant's keys; given with `with_encryption`. Without them, an encrypted request object is refused as one that does not decrypt |

### Storage

| Table | Holds |
|---|---|
| `oauth.authorization_request` | `tenant_id`, `id`, `secret_hash` (32 bytes, the hash of a browser's secret, null for a pushed request), `reference_hash` (32 bytes, the SHA-256 of a [pushed request](#pushed-authorization-requests)'s reference, unique in the tenant, null for a request kept for a browser), `client_id`, the checked request as `request` (`jsonb`, with its response type and mode; a request kept before they existed reads as `code` in the query; its checked [`authorization_details`](#the-parameter) among the other parameters), `received_at`, `expires_at`, `taken_at` (when a pushed request's reference was used, null until then and for a request kept for a browser; migration 0146) |
| `oauth.authorization_grant` | `tenant_id`, `id`, `client_id`, `user_id`, `session_id`, `scopes`, `audiences`, `organization` (null when the request named none), `id_token_claims` and `userinfo_claims` (the claims of the `claims` parameter it gives, at most 64 each, empty when none was asked; migration 0104), `authorization_details` (the [details](#rich-authorization-requests) the person agreed to, null when none; migration 0203), `status` (`active` or `revoked`), `created_at`, `revoked_at`, `revocation_reason` |
| `oauth.authorization_code` | `tenant_id`, `code_hash` (32 bytes, the key), `grant_id`, `client_id`, `redirect_uri`, `scopes`, `audiences`, `code_challenge`, `nonce`, `session_id`, `user_id`, `signed_in_at`, `methods`, `acr` (null when no level was reached), `issued_at`, `expires_at`, `redeemed_at`, and `dpop_key_thumbprint` (32 bytes, or null), the key a [DPoP-bound code](#dpop) must be redeemed with (migration 0128) |

All three are tenant tables under row-level security. The request and the code reference their client, and the code its grant, with the tenant in the reference. A pending request and a code hold the hash of a secret, never the secret. A check constraint keeps exactly one of the two hashes of a pending request, and the life of a pushed request at 600 seconds at most.

## Token endpoint and client authentication

Issue-56 builds the token endpoint, the four ways a client proves who it is there, and the access token issued for a code. Issue-57 adds [refresh tokens](#refresh-tokens) and [client credentials](#client-credentials); the ID token is Issue-59. The endpoint is at `/tenants/{slug}/oauth2/token` and answers `POST` with a form (`application/x-www-form-urlencoded`) only ([RFC 6749, section 3.2](https://www.rfc-editor.org/rfc/rfc6749#section-3.2)).

### The request

- Any other method is answered `405`; a body that is not a form is `invalid_request`.
- A body larger than 64 kibibytes is refused, as for every request.
- A parameter given more than once is `invalid_request`, since the specification forbids it.
- `grant_type` is required:
  - missing: `invalid_request`;
  - `authorization_code`, `refresh_token`, `client_credentials` and `urn:ietf:params:oauth:grant-type:token-exchange`: answered as the sections below say;
  - `urn:openid:params:grant-type:ciba`: [polling for a backchannel authentication request](#polling-the-token-endpoint);
  - `urn:ietf:params:oauth:grant-type:device_code`: [polling for a device request](#polling-for-a-device-request);
  - `urn:ietf:params:oauth:grant-type:jwt-bearer`: [the JWT bearer grant](#the-jwt-bearer-grant);
  - anything else: `unsupported_grant_type`.
- A client that is not allowed the grant it asks for is answered `unauthorized_client`.

### How a client proves who it is

A client proves who it is in exactly one of nine ways, and it must be the one it was registered with:

| Method | What the request carries |
|---|---|
| `client_secret_basic` | `Authorization: Basic` with the client identifier and the secret, each form-encoded before the pair is base64-encoded ([RFC 6749, section 2.3.1](https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1)) |
| `client_secret_post` | `client_id` and `client_secret` in the form |
| `private_key_jwt` | `client_assertion_type` `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and `client_assertion`, a JSON Web Token the client signed with its private key ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523)); `client_id` may be added and must then name the same client |
| `spiffe_jwt` | `client_assertion_type` `urn:ietf:params:oauth:client-assertion-type:jwt-spiffe`, `client_assertion`, a JWT-SVID of the workload the client is bound to, and `client_id` (draft-ietf-oauth-spiffe-client-auth-03, section 3.2); see [checking a JWT-SVID](#checking-a-jwt-svid) |
| `tls_client_auth` | `client_id` alone; the proxy in front of Hodor forwards the certificate the client presented in mutual TLS ([RFC 8705, section 2.1](https://www.rfc-editor.org/rfc/rfc8705#section-2.1)), or, for a workload's client, the names it holds |
| `self_signed_tls_client_auth` | `client_id` alone; the proxy forwards the certificate the client presented, one of its own keys ([RFC 8705, section 2.2](https://www.rfc-editor.org/rfc/rfc8705#section-2.2)) |
| `spiffe_x509` | `client_id` alone; the proxy forwards the client's X509-SVID, or its SPIFFE identifier (draft-ietf-oauth-spiffe-client-auth-03, section 3.3) |
| `linkerd_identity` | `client_id` alone; Linkerd's proxy forwards the client's Linkerd identity. Hodor's own method, registered nowhere |
| `none` | `client_id` alone, for a public client, which proves nothing and is held to PKCE instead |

The checks, in order:

1. **One method only.** A request that carries more than one is `invalid_request`: for example, both a `Basic` header and a `client_secret`, or both a secret and an assertion. A `client_assertion_type` other than the two above is `invalid_request`, and so is `Authorization` with a scheme other than `Basic`.
2. **The client exists and may get tokens.** It must be a client of this tenant, enabled, with its application enabled. Otherwise the answer is `invalid_client`.
3. **The method is the client's.** A client registered with `client_secret_basic` that sends its secret in the form is refused, and so is a confidential client that sends only its identifier. The answer is `invalid_client`.
4. **The proof holds.**
   - A secret is checked as [secrets](#secrets) says.
   - An assertion is checked as the next section says.
   - A JWT-SVID is checked as [checking a JWT-SVID](#checking-a-jwt-svid) says.
   - A forwarded identity is checked as [an identity forwarded by a proxy](#an-identity-forwarded-by-a-proxy) says, and a certificate of a client that is not a workload as [a certificate of the tenant's authorities, or of the client's keys](#a-certificate-of-the-tenants-authorities-or-of-the-clients-keys) says.

The [pushed request endpoint](#pushed-authorization-requests), revocation and introspection authenticate a client the same way.

An `invalid_client` is answered with status `401`. When the client used `Basic`, the answer also carries `WWW-Authenticate: Basic realm="{issuer}"`, as RFC 6749 requires. Every other error is answered with status `400`. The client is told only the error, never which check failed; the reason is in Hodor's logs.

### Checking a client assertion

An assertion is a compact JSON Web Signature of at most 8 kibibytes. When the form carries no `client_id`, the assertion's `iss` is read first, only to know whose keys to check it with. It is then checked as follows, and nothing else it says is used before its signature has been checked:

| Check | Refused when |
|---|---|
| Shape | It is not three base64url parts, or its header or claims are not JSON objects |
| Algorithm | The header's `alg` is not `ES256`, `RS256` or `PS256`, or is `RS256` for a client held to a [security profile](#security-profiles), the FAPI 2.0 Security Profile or [FAPI 1.0 Advanced](#fapi-10-advanced). `none` and the shared-secret algorithms can never be named |
| Key | The header names a `kid` the client does not have, or names none while more than one of the client's keys fits the algorithm. The key must fit the algorithm: a P-256 key for `ES256`, an RSA key for `RS256` and `PS256`, and the key's own `alg` when it has one. The client's keys are those kept by Hodor, or those [at its address](#keys-at-the-clients-address), fetched again first when the `kid` is not among them |
| Signature | It does not verify over the first two parts, exactly as they arrived |
| `iss` and `sub` | Either is not the client's identifier |
| `aud` | It does not hold the tenant's issuer or the address of the token endpoint, `{issuer}/oauth2/token`. Both are accepted: RFC 7523 names the token endpoint, and the revision of OAuth 2.1 recommends the issuer. At the [pushed request endpoint](#pushed-authorization-requests), revocation and introspection, the address of the endpoint itself is accepted as well. When the operator gives [the endpoints for mutual TLS](#the-endpoints-for-mutual-tls) a second address, the token endpoint and the endpoint itself at that address are accepted too. For a client held to the [FAPI 2.0 Security Profile](#security-profiles), `aud` must be the issuer as a single string, and nothing else is accepted; a client held to [FAPI 1.0 Advanced](#fapi-10-advanced) is accepted as any client is |
| `exp` | Missing, in the past (allowing 60 seconds for clocks), or more than 5 minutes ahead: an assertion is for one request, and a long one would have to be remembered long |
| `nbf`, `iat` | In the future, allowing 60 seconds |
| `jti` | Missing, longer than 255 characters, or seen before for this client |

**An assertion is used once.** As soon as it has been checked, and before anything else is done with the request, its `jti` is remembered with the client until the assertion expires. A second request with the same `jti` is refused, even when the first one failed afterwards, for example on a wrong code: an assertion that was sent once may have been seen by someone else.

A client key on P-384 or Ed25519 can be registered but cannot yet sign an assertion that Hodor accepts. Hodor's signature checking covers `ES256`, `RS256` and `PS256` today.

### Checking a JWT-SVID

Issue-106. A client using `spiffe_jwt` proves who it is with a JWT-SVID, as [draft-ietf-oauth-spiffe-client-auth-03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-spiffe-client-auth-03), section 3.2, writes it, with the choices of [Decision 0055](../../decisions/0055-spiffe-jwt-client-authentication.md). A JWT-SVID is a JSON Web Token that the workload's trust domain signed: SPIRE, or a mesh, gives it to the workload, and the client holds no secret and no key of its own.

**The client is the one `client_id` names.** The draft makes `client_id` optional and, without it, makes the SPIFFE identifier the client identifier; no client of Hodor has such an identifier, so a request without `client_id` is `invalid_client`. The client must use `spiffe_jwt`, as for every method.

**The keys are the bundle's of the client's trust domain**: the trust domain of the tenant named in the client's [SPIFFE identifier](#the-spiffe-identifier-of-a-client), found through the keys context, and its bundle's `jwt-svid` elements ([trust domains](keys.md#trust-domains)). A tenant that does not trust that trust domain, or trusts it through the mesh with no bundle, refuses every JWT-SVID of the client. Nothing the JWT-SVID says chooses where the keys come from: `iss` is not read.

It is then checked as follows, and nothing it says is used before its signature has been checked:

| Check | Refused when |
|---|---|
| Shape | It is larger than 8 kibibytes, is not three base64url parts, or its header or claims are not JSON objects |
| Header | `alg` is not `ES256`, `RS256` or `PS256`; `kid` is missing or not text, which the JWT-SVID specification requires; `typ`, when present, is neither `JWT` nor `JOSE` |
| Key | The bundle has no `jwt-svid` element of that `kid`, or the element does not fit the algorithm: a P-256 key for `ES256`, an RSA key for `RS256` and `PS256`, and the element's own `alg` when it has one |
| Signature | It does not verify over the first two parts, exactly as they arrived |
| `sub` | It is not, byte for byte, the client's SPIFFE identifier: a JWT-SVID of another workload, even of the same trust domain, is refused |
| `aud` | It is not exactly one value, the tenant's issuer, written as one text or as an array of one. The draft names the issuer as the sole value, so neither the address of an endpoint nor another tenant's issuer is accepted |
| `exp` | Missing, in the past (allowing 60 seconds for clocks), or more than 1 hour ahead, so that what is remembered of it is kept for an hour at most |
| `nbf`, `iat` | In the future, allowing 60 seconds |

`jti` is neither needed nor read: SPIFFE does not require it.

**A JWT-SVID is used once.** As soon as it has been checked, and before anything else is done with the request, the SHA-256 of its first two parts, as they arrived, is remembered with the client until it expires, in the register of client assertions, `oauth.client_assertion`, marked as a JWT-SVID's. A second request with the same JWT-SVID is refused, even when the first one failed afterwards. The signature is left out of the hash, so that a JWT-SVID whose ECDSA signature was rewritten into another that verifies is still the same JWT-SVID. A workload therefore sends a fresh JWT-SVID with each request; one that SPIRE's cache hands it a second time is refused, and keeping the access token until it expires avoids asking.

Every refusal is `invalid_client`, as for any other method; the reason is in Hodor's logs. The same checks hold at [the revocation and introspection endpoints](#the-requests).

### An identity forwarded by a proxy

Issue-107 lets a workload prove who it is with the identity its service mesh gave it, with no secret: the certificate it presented to the proxy in front of Hodor, or the identity Linkerd's proxy asserts ([Decision 0029](../../decisions/0029-hodor-in-a-service-mesh.md#a-workload-proves-who-it-is-in-one-of-three-ways), [Decision 0056](../../decisions/0056-forwarded-client-identity.md)). Which header the proxy writes, and when Hodor believes it, is [the caller's identity from a proxy](../../api/api-spec.md#the-callers-identity-from-a-proxy): only the header the operator names, only from a trusted proxy, only its nearest element. What reaches the OAuth context is one of three:

| Forwarded | From |
|---|---|
| A certificate, with the certificates the proxy gave as its chain | `Client-Cert` and `Client-Cert-Chain`; or `Cert` and `Chain` of `X-Forwarded-Client-Cert` |
| The names of a certificate, without the certificate | `URI` and `DNS` of `X-Forwarded-Client-Cert` when it has no `Cert`, as Istio forwards it by default |
| A Linkerd identity | `l5d-client-id` |

The request names its client with `client_id` in the form and carries no other credential. RFC 8705 requires `client_id`; the SPIFFE draft lets it be left out, and Hodor requires it, as for a JWT-SVID ([Decision 0055](../../decisions/0055-spiffe-jwt-client-authentication.md)). A request that also carries a secret or an assertion uses more than one method, and a client of these methods that sends them is refused as using another method. A client of `none` is answered as before, whatever a proxy forwards.

The checks, in order, after those of every method; each refusal is `invalid_client`, and Hodor's log says which one failed:

1. **An identity was forwarded.** None reaches Hodor when no header is named, when the connection is not from a trusted proxy, or when the nearest element does not read.
2. **It is of the kind the method takes.** A certificate or its names for `tls_client_auth` and `spiffe_x509`; a Linkerd identity for `linkerd_identity`.
3. **The trust domain of the client's identity is one of the tenant's.** It is found by its name, read from the client's identity, the host of a SPIFFE identifier or what follows the control plane's namespace in a Linkerd identity, in the tenant alone, through the keys context's `TrustDomainService`: a trust domain of another tenant is never read, even under the same name. One that was removed trusts nothing from the next request.
4. **The names match the client's identity, exactly.**
   - `spiffe_x509`: the certificate is an X509-SVID, with exactly one URI, which is the client's SPIFFE identifier. Forwarded names hold exactly one `URI`, the same.
   - `tls_client_auth`: one of the certificate's URIs is the client's SPIFFE identifier, or one of its DNS names is the client's Linkerd identity, as `tls_client_auth_san_uri` and `tls_client_auth_san_dns` of RFC 8705 match. Forwarded names the same way.
   - `linkerd_identity`: the forwarded identity is the client's Linkerd identity.
5. **The identity is trusted**, by the trust domain's source:

| Source of the trust domain | A certificate | Names or a Linkerd identity, without a certificate |
|---|---|---|
| `uploaded` or `bundle_endpoint` | Checked against the bundle, below | Refused: there is nothing to check against the bundle |
| `mesh` | Its names are believed: the mesh checked it, and the trust domain has no bundle | Believed, for the same reason |

**Checking a certificate against a bundle.** The certificate must have a path to an authority of the trust domain's bundle, checked as a TLS client's certificate is, by the cryptography adapter:

- **The authorities** are the bundle's `x509-svid` elements whose certificate is an authority, with the basic constraint `cA`, and holds the element's key: its public key is the element's, the same curve and point or the same modulus and exponent. An element that is not such an authority is passed over and trusts nothing. Only the bundle of the identity's own trust domain is used, never another trust domain's nor the system's, as the SPIFFE draft requires.
- **The path** runs from the certificate to an authority through any of the certificates of the forwarded chain, at most 10 of them, in whatever order they came; a certificate missing from the chain is never fetched. Every signature on it is checked: ECDSA on P-256, P-384 and P-521, RSA of 2048 bits or more with PKCS #1 v1.5 or PSS, and Ed25519.
- **Every certificate of the path** is within its validity at the time of the request. Each one between the certificate and the authority is an authority itself, and the name constraints of each are kept. The URI constraints of the authority the path ends at, such as those of the tenant's own [certificate authority](keys.md#the-certificate-authority-of-a-tenant), are read by Hodor itself: every URI of the certificate and of the path's intermediates must be within them ([checking a path under the authority](keys.md#checking-a-path-under-the-authority)). An intermediate that constrains URIs refuses every certificate below it, since the library does not read such constraints.
- **No intermediate of the path holds a withdrawn key.** The keys of the intermediates the tenant's authority signed and an administrator withdrew are read at every check, and a path through one of them is refused, under any trust domain of the tenant ([withdrawing an intermediate](keys.md#withdrawing-an-intermediate)).
- **The certificate itself** is not an authority and, when it names extended key usages, holds `clientAuth`.

A certificate the proxy forwards is never stored. Only its thumbprint goes into a token, when the client asks for [certificate-bound access tokens](#certificate-bound-access-tokens).

### A certificate of the tenant's authorities, or of the client's keys

Issue-146. A client that is not a workload ([the certificate of a client of mutual TLS](#the-certificate-of-a-client-of-mutual-tls)) is checked by these steps instead of steps 3 to 5 above, after the first two; each refusal is `invalid_client`, and Hodor's log says which one failed:

1. **A certificate was forwarded**, not names alone: names say nothing about who issued the certificate, so they authenticate no such client.
2. **For `tls_client_auth` with a subject value:**
   - **The certificate has a path to one of the tenant's [authorities for client certificates](#authorities-for-client-certificates)**, checked as [a certificate against a bundle](#an-identity-forwarded-by-a-proxy) is: through any of the certificates the proxy forwarded as its chain, at most 10, every signature checked, every certificate of the path within its validity at the time of the request and each one between the certificate and the authority an authority itself, the certificate not an authority and, when it names extended key usages, holding `clientAuth`. A tenant with no authority refuses every such client.
   - **The certificate holds the client's subject value**, matched as the member says.
3. **For `self_signed_tls_client_auth`:**
   - **The certificate is within its validity** at the time of the request.
   - **Its public key is one of the client's keys**: the same curve and point, or the same modulus and exponent. The keys are those Hodor keeps, or those at the client's key set address, fetched again at most once a minute when none holds the key, as for an assertion whose `kid` is unknown. No path is checked: the client registered the key.

A certificate that passes is bound to the client's tokens as any other when the client asks for [certificate-bound access tokens](#certificate-bound-access-tokens).

### Certificate-bound access tokens

Issue-108. A client may ask for access tokens bound to the certificate its requests come with, as [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705), sections 3 and 4, writes it, with the choices of [Decision 0057](../../decisions/0057-certificate-bound-access-tokens.md). A bound token is worth nothing without the certificate: whoever accepts it checks that the request presenting it came with the same one.

**Which clients.** A client with `tls_client_certificate_bound_access_tokens` set, the client metadata of RFC 8705, section 3.4: any client but one using `linkerd_identity`, a public one included, whatever its method. The binding does not depend on how the client proved who it is.

**The certificate** is the one the proxy in front of Hodor forwarded with the request, read as [the caller's identity from a proxy](../../api/api-spec.md#the-callers-identity-from-a-proxy) says. Its **thumbprint** is the SHA-256 of its DER encoding, `x5t#S256` written in base64url without padding:

| Forwarded | Thumbprint |
|---|---|
| A certificate: `Client-Cert`, or `Cert` of `X-Forwarded-Client-Cert` | The SHA-256 of the certificate. `Hash` is then not read |
| The names of a certificate with Envoy's `Hash`, as Istio forwards them by default | `Hash`, the SHA-256 of the same certificate in hexadecimal. One that is not 64 hexadecimal digits gives none |
| The names alone, or a Linkerd identity | None |

**Issuing.** Every access token issued to such a client carries `cnf`, `{"x5t#S256": "<thumbprint>"}` (RFC 8705, section 3.1): with a code, at a refresh, with client credentials and by token exchange. A request of such a client that came with no thumbprint is refused with `invalid_request`, before the code is redeemed or the refresh token used: the client asked for its tokens to be bound, and a token that is not would be accepted without the certificate. A client that does not ask gets tokens without `cnf`, whatever its request came with. The answer's `token_type` stays `Bearer`.

**Refresh tokens of a public client** are bound too (RFC 8705, section 4). The family a code starts for a public client that asks for bound tokens keeps the thumbprint of the request that redeemed the code, and a refresh of that family must come with the same certificate. One that comes with none, or with another, is refused with `invalid_grant`, before anything else is done with the token, and the family is not revoked: whoever presents the token without the certificate may not end the client's family. A confidential client's refresh tokens are bound to its authentication already; its family keeps no thumbprint, so that a workload whose certificate is renewed goes on refreshing, and each access token is bound to the certificate of its own request.

**Where a bound token is checked.** Wherever Hodor accepts an access token as a credential, once the token's signature, issuer and expiry have been checked: a token with `cnf` must come with a certificate whose thumbprint is its `x5t#S256`, byte for byte. A token whose `cnf` holds no `x5t#S256` that reads is refused too.

| Where | Refused as |
|---|---|
| [UserInfo](#userinfo) | `401` with `invalid_token` |
| The Authorization API and the SCIM server, through the resource access use case ([resource servers](#resource-servers)) | `401` with `invalid_token` |
| The subject token and the actor token of a [token exchange](#token-exchange) | `invalid_request`, as any token it refuses. A subject token bound to the certificate of the person's client is refused, since the agent presenting it is not its holder |
| The signing of an intermediate, at the administration interface, through the resource access use case ([who may sign](keys.md#who-may-sign)) | `401` `admin.not_authenticated` |
| Every other operation of the administration interface | It accepts no OAuth access token, only the [credential context's](credential.md#access-tokens) access tokens and API keys ([who may call it](../../api/admin-api.md#who-may-call-it)): a bound token is refused there with or without its certificate |

**Introspection answers `cnf`** and does not compare it: its caller is a resource server asking about a token it was given, and the certificate of the introspection request is the resource server's own. The resource server compares the `cnf` it is answered with the certificate its own caller presented (RFC 8705, section 3.2). **Revocation** does not compare either: only the client the token was issued to may revoke it, after proving who it is. A resource server that checks tokens by itself must read `cnf` and compare it; one that ignores it accepts a bound token without its certificate.

### DPoP

Issue-144. A client may bind its tokens to a key it holds by sending a proof of that key with its requests, as [OAuth 2.0 Demonstrating Proof of Possession (DPoP), RFC 9449](https://www.rfc-editor.org/rfc/rfc9449), writes it, with the choices of [Decision 0053](../../decisions/0053-dpop.md), [Decision 0086](../../decisions/0086-dpop-as-built-first.md), [Decision 0090](../../decisions/0090-dpop-nonces-and-proofs-at-hodor-s-own-resource-servers.md) and [Decision 0102](../../decisions/0102-finishing-dpop-security-profiles-and-encryption.md). A bound token is worth nothing without the key: whoever accepts it checks a fresh proof of the same key with each request.

**A proof** is a JSON Web Token the client signs with its key and sends in the `DPoP` header. One header, at most 4 kibibytes; a request with two `DPoP` headers is refused. It is checked in this order, and the first check that fails refuses it:

| Check | Refused when |
|---|---|
| Shape | It is not a compact JSON Web Signature, or its header or claims are not JSON objects |
| `typ` | It is not `dpop+jwt` |
| `alg` | It is not `ES256`, `PS256` or `RS256`. `none` and every shared-secret algorithm are refused by not being among these |
| `jwk` | The header holds no `jwk`, or one Hodor would not accept as a client's key ([keys](#keys)): a key with a private part above all, a key of another kind than the algorithm needs, an RSA key under 2048 bits |
| Signature | It does not verify with that `jwk` |
| `htm` | It is not the request's method, `POST` or `GET`, compared exactly |
| `htu` | Without its query and fragment, and compared as [RFC 3986, sections 6.2.2 and 6.2.3](https://www.rfc-editor.org/rfc/rfc3986#section-6.2.2) normalize both (the scheme and the host in lower case, the default port left out, an empty path as `/`, percent-encodings of unreserved characters decoded and the others in upper case, Decision 0103), it is not the address of the endpoint the request reached, built from `HODOR_PUBLIC_URL`, never from the request's `Host`; or, when the operator gives [the endpoints for mutual TLS](#the-endpoints-for-mutual-tls) a second address, the same endpoint under `HODOR_MTLS_PUBLIC_URL` |
| `iat` | It is not a number, or more than 60 seconds away from Hodor's clock, either way |
| `jti` | It is not text of 1 to 64 characters |
| `ath` | At a resource, it is not the SHA-256 of the access token presented, in base64url. At the token and pushed request endpoints it is not read |
| `nonce` | In a tenant that [asks for nonces](#dpop), it is missing or is not one of the two nonces in force. Refused with `use_dpop_nonce`, not `invalid_dpop_proof`. In a tenant that does not ask, it is not read |
| Replay | Its `jti` was seen before with the same key, within the proof's life |

**The key's thumbprint** names the key in everything a proof binds: the SHA-256 of the key's required members written as RFC 7638 says, in base64url, 43 characters. `{"crv","kty","x","y"}` for an elliptic curve key, `{"e","kty","n"}` for an RSA key.

**Remembered by their `jti`.** Every proof that passes is remembered with its key's thumbprint until it can no longer be accepted, 60 seconds after its `iat`, in `oauth.dpop_proof` under row-level security. Remembering is one conditional insert: of two requests with the same proof at the same moment, exactly one goes on. The worker removes what has expired, as `dpop_proofs`. A proof of one tenant is remembered in that tenant, and a proof made for another tenant's address is refused by its `htu` before it is remembered. Every server of an installation shares the record, so a proof replayed at another server is refused there too. Redis, when an installation has it, will take the record off PostgreSQL with [Issue-236](../../product/epics.md#milestone-35-keys-held-elsewhere-and-high-availability), PostgreSQL staying the record whenever Redis is missing or fails ([Decision 0102](../../decisions/0102-finishing-dpop-security-profiles-and-encryption.md)).

**Nonces.** A tenant may ask every proof to carry a nonce Hodor gave, so that a proof cannot be made ahead of time. It asks with `nonces_required` of its [DPoP policy](tenant.md#dpop-policy), off by default.

- **A nonce is derived, never stored.** It is the HMAC-SHA-256, under the tenant's [pairwise secret](#pairwise-subject-identifiers), of `hodor.dpop.nonce`, a zero byte, the tenant's identifier, a zero byte and the number of the current five-minute window since the Unix epoch, as eight bytes, big-endian; written in base64url, 43 characters. Every node of Hodor derives the same nonce, and one tenant's nonce is never another's.
- **Two are in force at once**, the current window's and the one before it, so a nonce lives five to ten minutes.
- **A proof without a nonce, or with one that is not in force,** is refused with `use_dpop_nonce`, and the answer carries the current nonce in a `DPoP-Nonce` header. The nonce is checked after every other check of the proof and before the proof is remembered: a proof that fails another check is refused for that, and a proof refused for its nonce does not use up its `jti`.
- **Only a refusal gives a nonce.** A client keeps the one it was given, and sends it with every proof until it is refused again.

**A refused proof** is answered `400` with `invalid_dpop_proof` at the token and pushed request endpoints, and `401` with `WWW-Authenticate: DPoP error="invalid_dpop_proof"` at UserInfo, the Authorization API and the SCIM server. The signing of an intermediate answers its own `401` with `admin.not_authenticated`, as it does for every token it refuses ([who may sign](keys.md#who-may-sign)). A proof refused for its nonce is answered the same way with `use_dpop_nonce` in place of `invalid_dpop_proof`, and every answer of such a refusal, the signing of an intermediate's too, carries the `DPoP-Nonce` header. The reason is in Hodor's log, never in the answer.

**At the token endpoint**, a request with a proof gets tokens bound to its key, whatever its grant: a code, a refresh, client credentials or token exchange.

- The access token carries `cnf` with `jkt`, the key's thumbprint, and the answer's `token_type` is `DPoP`.
- A client that asks for bound tokens, with `dpop_bound_access_tokens` set (RFC 9449, section 5.2), must send a proof with every token request; without one the request is refused with `invalid_request`, before the code is redeemed or the refresh token used.
- A request without a proof, of a client that does not ask, gets tokens as before.
- **A public client's refresh tokens** are bound to the key of the proof that redeemed the code: the family keeps the thumbprint, and a refresh of that family must come with a proof of the same key. One without a proof, or with a proof of another key, is refused with `invalid_grant`, and the family is not revoked. A confidential client's refresh tokens are bound by its authentication; its family is held to no thumbprint, a client of a FAPI 2.0 profile's included, and each access token is bound to the key of its own request (Decision 0098).
- **A client bound to its certificate too** ([certificate-bound access tokens](#certificate-bound-access-tokens)) that sends a proof gets tokens bound to both: `cnf` holds `x5t#S256` and `jkt`, and each is checked wherever the token is presented. A client of [a certificate of the tenant's authorities, or of the client's keys](#a-certificate-of-the-tenants-authorities-or-of-the-clients-keys) is bound to its certificate as a workload's client is.

**The authorization code** is bound to a key in one of two ways, and then is redeemed only with a proof of that key; a redemption with another key or without a proof is `invalid_grant`, as every refusal of a code is:

- **`dpop_jkt`** in the authorization request, the thumbprint the client will prove: 43 characters of base64url, read only for a response type that returns a code.
- **A proof at the [pushed request endpoint](#pushed-authorization-requests)**, checked with the address of that endpoint: its key binds the code the pushed request will give. A pushed request that carries both a proof and `dpop_jkt` must name the same key; otherwise it is refused with `invalid_dpop_proof`.

**Where a bound token is checked.** A token whose `cnf` holds `jkt` must be presented with the `DPoP` scheme, `Authorization: DPoP <token>`, together with a proof of that key whose `ath` is the token's hash. Presented as `Bearer`, in a form body, or with a proof of another key, it is refused. A token without `jkt` presented with the `DPoP` scheme is refused too, so that a proof never stands for a binding the token does not have.

| Where | A proof is |
|---|---|
| [UserInfo](#userinfo) | Checked, with `htu` the address of UserInfo and the method of the request |
| The Authorization API, the SCIM server and the signing of an intermediate, through the resource access use case | Checked as at UserInfo, with `htu` the address the request reached, built from `HODOR_PUBLIC_URL` and the request's path, or from the tenant's [host](tenant.md#a-tenants-host) on the host, and the method of the request. An API key of the Authorization API is not an access token and is presented only as `Bearer` |
| [`hodor-ext-authz`](../../operations/hodor-ext-authz.md) | Not read: a token whose `cnf` holds `jkt` is denied, since the service checks no proof ([Decision 0090](../../decisions/0090-dpop-nonces-and-proofs-at-hodor-s-own-resource-servers.md)) |
| The subject token and the actor token of a [token exchange](#token-exchange) | Not read: a token bound to a key is refused, since the request presenting it proves no key for it |
| [Introspection](#introspection) | Not needed: it answers `cnf`, as it does for a certificate, for the resource server to check the proof its own caller sent |
| [Revocation](#revocation) | Not needed: only the client the token was issued to may revoke it, after proving who it is |

### The endpoints for mutual TLS

Issue-146. A browser that is asked for a client certificate may show a person a choice they cannot make sense of, so the web server in front of Hodor should ask for one only where clients of mutual TLS call. RFC 8705, section 5, lets a server name such addresses in `mtls_endpoint_aliases` ([Decision 0087](../../decisions/0087-certificates-of-clients-that-are-not-workloads.md)).

- **`HODOR_MTLS_PUBLIC_URL`**, empty by default, is the second address, written as `HODOR_PUBLIC_URL` is: a scheme, a host and a port, no path. When it is set, [discovery](#discovery) names, in `mtls_endpoint_aliases`, the token, pushed request, revocation, introspection, UserInfo and device authorization endpoints, and the backchannel authentication endpoint when the tenant's discovery names it ([Decision 0103](../../decisions/0103-what-the-fapi-plans-asked-of-hodor.md)), under `{HODOR_MTLS_PUBLIC_URL}/tenants/{slug}/oauth2`. The issuer, and every other address, stays under `HODOR_PUBLIC_URL`. On a [tenant's host](tenant.md#a-tenants-host) discovery names no aliases: the host's regular endpoints take a certificate the trusted proxy forwards, as the first address does, when the operator's web server asks for one there.
- **Hodor does not tell the two addresses apart.** Both reach the same server, which reads a certificate only from the header a trusted proxy writes. The web server asks for a certificate at the second address and forwards it, and at the first asks for none and removes the header a client could send: [the web server in front](../../operations/install-with-docker.md#clients-of-mutual-tls) says how.
- **A request without a certificate** is answered as at any address: a client of mutual TLS is `invalid_client`, and a client that asked for [certificate-bound access tokens](#certificate-bound-access-tokens) is refused with `invalid_request`.
- **A client assertion** may name the token endpoint at the second address, or the endpoint it was sent to there, in its `aud` ([checking a client assertion](#checking-a-client-assertion)).
- **A DPoP proof** may name, in `htu`, the endpoint it was sent to at either address: the same endpoint, never another ([DPoP](#dpop)).

The server refuses to start with a value that is not such an address, and says when it starts which address it names.

### Redeeming a code for tokens

With `grant_type=authorization_code`, the request carries `code`, `redirect_uri` and, when the code was issued with a challenge, `code_verifier`.

- **Redemption:** the code is redeemed by the rules of [redeeming a code](#redeeming-a-code); any refusal is `invalid_grant`.
- **Grant:** the grant the code was issued under must still be active.
- **Client:** the client must be allowed the `authorization_code` grant; otherwise the answer is `unauthorized_client`.

### The access token

The access token is a JSON Web Token per [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068), signed by the [keys context](keys.md) with the tenant's active `ES256` key.

| Part | Value |
|---|---|
| Header | `alg` `ES256`, `typ` `at+jwt`, `kid` the identifier of the key version that signed, as the [published key set](keys.md) names it |
| `iss` | The tenant's issuer |
| `sub` | The person, as the client knows them: their user identifier, or for a [pairwise client](#pairwise-subject-identifiers) the pairwise identifier of its sector, as in its ID token; for [client credentials](#client-credentials), the client's identifier, or its principal's for a [client that acts as a workload](#clients-that-act-as-a-workload); for [the JWT bearer grant](#the-access-token-of-an-assertion), the person or the workload the assertion names |
| `aud` | The audiences of the code: the resource servers of the request. When the scopes hold `openid`, the issuer is one of the audiences too, so that the same token reads [UserInfo](#userinfo); a request that named no resource server gets the issuer alone |
| `client_id` | The client |
| `scope` | The scopes of the code, separated by spaces |
| `iat`, `exp` | When it was issued, and that plus the client's access token lifetime |
| `jti` | 16 random bytes, base64url, unique to this token. It names the token's record in [the register of access tokens](#the-register-of-access-tokens) |
| `auth_time` | When the person signed in; absent for client credentials, where nobody signed in |
| `acr` | The level the sign-in reached, as the code says, and for a refreshed token as the code the refresh tokens came from says. Left out when it reached none, and for client credentials |
| `amr` | The methods of the sign-in, named as [methods and assurance](#methods-and-assurance) says. Left out when none of them has a name in RFC 8176, and for client credentials |
| `org_id` | The [organization of the sign-in](#the-organization-of-a-sign-in), by its identifier. Left out when the request named none, and for client credentials |
| `groups` | With the scope `groups`, the person's [effective groups](#the-groups-claim) when the token is issued. Left out without it, for a person in more than 100 groups, and for client credentials |
| `principal_kind` | `service_account` or `agent`, for the token of a [client that acts as a workload](#clients-that-act-as-a-workload), and of [the JWT bearer grant](#the-access-token-of-an-assertion) for a workload. Left out otherwise |
| `act` | For a token made by [token exchange](#token-exchange): who acts for the subject, the newest actor outermost. Left out otherwise |
| `authorization_details` | The [details](#in-the-tokens) the person agreed to whose type belongs to a resource server among `aud`, as agreed or [narrowed](#narrowing). Left out when there are none (Issue-197) |
| `cnf` | `{"x5t#S256": "…"}`, the thumbprint of the certificate the request came with, for a client that asks for [certificate-bound access tokens](#certificate-bound-access-tokens); `{"jkt": "…"}`, the thumbprint of the key of the request's [DPoP](#dpop) proof; both members when both apply. Left out otherwise |

A client's [claim mappers](#claim-mappers) that name the access token add their claims after these, never in place of one.

`acr`, `amr` and `auth_time` are the authentication claims of [RFC 9068, section 2.2.1](https://www.rfc-editor.org/rfc/rfc9068#section-2.2.1): a resource server that guards an operation behind a strong sign-in reads them from the token. `sid` is in the [ID token](#the-id-token) only.

**No signed token outlives the rotation overlap.** The keys context keeps a retiring key published for `RotationPolicy::LONGEST_SIGNED_LIFETIME`, one hour, after it stops signing. The token policy therefore refuses an access or ID token lifetime longer than that, and the token endpoint refuses to sign one: a token checked after its key left the key set would be refused by everyone.

A tenant without an active signing key cannot issue tokens. The worker makes the first key ([keys](keys.md)), and the answer is `500` with `server_error` until it has.

### Refresh tokens

A refresh token lets a client get new access tokens for a grant without the person, until the token, its grant or the person's standing ends ([Decision 0004](../../decisions/0004-token-formats.md), [RFC 9700, section 4.14](https://www.rfc-editor.org/rfc/rfc9700#section-4.14)).

**When one is issued.** A code is exchanged for a refresh token as well when the client is allowed the `refresh_token` grant. Every refresh token of a grant belongs to one **family**, which starts with the code and moves one **generation** at each use.

**Whether it outlives the session.** OpenID Connect gives `offline_access` for access that goes on after the person has left ([OpenID Connect Core, section 11](https://openid.net/specs/openid-connect-core-1_0.html#OfflineAccess)):

- **With `offline_access`** among the scopes of the code, the family does not depend on the session it was made in.
- **Without it**, the family lasts only as long as that session. A refresh after the session has ended, been revoked or expired is refused.

Either way the person must still be allowed to sign in: a suspended, deactivated or deleted user's families stop working.

**What a refresh token is.** 32 bytes, written as base64url without padding, 43 characters, like a code. Hodor keeps only the SHA-256 hash of each, with its family and generation.

- The first token of a family is 32 random bytes.
- Each next one is derived from the one before: the SHA-256 of the family's secret followed by the presented token. The family's secret is 32 random bytes, made when the family starts and kept sealed by the tenant's secret box ([secrets at rest](../../security/secrets-at-rest.md)). Without that secret, a stolen token tells nothing about the tokens after it, and without the token, the sealed secret tells nothing either.

**A refresh**, `grant_type=refresh_token` with `refresh_token` and, if the client wants fewer scopes, `scope`. The checks, in order:

1. The client must be allowed the `refresh_token` grant; otherwise `unauthorized_client`.
2. The token is found by the hash of what was presented. An unknown token, a token of another tenant and a malformed one are all `invalid_grant`.
3. **A family bound to a certificate** ([refresh tokens of a public client](#certificate-bound-access-tokens), or of a client held to the [FAPI 2.0 Security Profile](#security-profiles)) must be refreshed with that certificate, and **a family bound to a key** ([DPoP](#dpop)) with a proof of that key. Otherwise `invalid_grant`, and nothing is revoked.
4. The family must still stand: not revoked, before its absolute lifetime and used within its idle time, both from the client's [token policy](#token-policy) when the family started. Otherwise `invalid_grant`.
5. **The client must be the one the family was issued to.** A token presented by another client has leaked: the family is revoked, and the answer is `invalid_grant`.
6. **A token that is not the newest of its family has been used before.** Within the retry window it may be [a retry](#a-retry-of-the-same-request). Otherwise this is reuse: the family and its grant are revoked, and everything issued from them with them, and the answer is `invalid_grant`.
7. The grant must still be active, the person allowed to sign in, a member of the grant's [organization](#the-organization-of-a-sign-in) if it has one and, without `offline_access`, the session still active; otherwise `invalid_grant`.
8. `scope`, when given, must hold only scopes of the family; otherwise `invalid_scope`. A refresh can narrow the scopes of its access token and never widen them. The family keeps its own scopes, so a later refresh can ask for all of them again ([RFC 6749, section 6](https://www.rfc-editor.org/rfc/rfc6749#section-6)).
9. `resource`, when given, must be one of the family's audiences; the access token is then for it alone. Otherwise `invalid_target`.
10. `authorization_details`, when given, must be [covered](#narrowing) by the family's details; otherwise `invalid_authorization_details`. The access token carries those, or without the parameter every detail of the family for its audiences (Issue-197).

Then the family moves one generation, the presented token stops being the newest, and the answer carries a new access token and the next refresh token. It carries no ID token: nobody signed in again. With `openid` among the scopes the access token asks for, the issuer is one of its audiences, as with a code. Moving is one conditional change in storage that names the generation it moves from. Of two refreshes with the same token at the same moment, exactly one moves the family; the other finds the token one generation old and is answered as a retry.

**A family that is kept.** A family of a client held to a [security profile](#security-profiles) is bound to the client's certificate from its start when the client asks for certificate-bound tokens, and to no DPoP key. While the client is held to the profile, a refresh does not move the family: after the same checks, the answer carries the presented refresh token again, and the family records only its last use, under the same condition on its generation, so that its idle time starts again. A family that started before the client was held to the profile is kept from its next refresh too. A client taken out of the profile moves its families again from their next refresh.

#### A retry of the same request

A client whose answer was lost, by a network that failed after Hodor answered, presents the same token again. Treating that as reuse would end a family that nobody stole. So within the **retry window**, 10 seconds by default and 0 to 60 as configured with `HODOR_REFRESH_RETRY_SECONDS`, a token one generation old is answered again instead, when:

- it is presented by the same client, which has authenticated again;
- it asks for the same scopes and resource as the request that moved the family;
- the family has not moved again since.

The answer is a new access token, with a new `jti`, and **the same next refresh token** as before: Hodor derives it again from the presented token and the family's secret, and checks that its hash is the newest of the family. Nothing of an answer is ever stored, neither the access token nor the refresh token.

What the window allows: someone who stole the token one generation old and presents it within those seconds gets what the client got, a token of the same family. Without the window, that thief would end the family instead; with it, the thief and the client share the newest token, and the first time either uses it, the other's next use is reuse and ends the family. A window of 0 turns retries off.

#### What ends a family

| Event | How |
|---|---|
| Reuse of a token, or a token presented by another client | The family is revoked; on reuse its grant as well |
| The grant revoked, such as by a second use of its code | The family's next refresh is refused |
| The session ended, without `offline_access` | The family's next refresh is refused |
| The person may no longer sign in | The family's next refresh is refused |
| The person is no longer a member of the grant's organization | The family's next refresh is refused |
| The client or its application disabled, or the client no longer allowed the `refresh_token` grant | The family's next refresh is refused |
| The absolute lifetime or the idle time passed | The family's next refresh is refused |
| The client revoked a refresh token of the family at the [revocation endpoint](#revocation) | The family and its grant are revoked |
| The person was [deprovisioned through SCIM](provisioning.md#deprovisioning) | Every active grant of the person is revoked at once, so their families and the access tokens issued from them stop being in force |
| The person was suspended or removed by an administrator ([removing and suspending a person](identity.md#removing-and-suspending-a-person)) | The same |

### Client credentials

With `grant_type=client_credentials`, a confidential client gets an access token for itself, with nobody signed in ([RFC 6749, section 4.4](https://www.rfc-editor.org/rfc/rfc6749#section-4.4)).

- **The client** must be allowed the `client_credentials` grant, which only confidential clients can be. A public client is answered `unauthorized_client`.
- **`scope`** holds scopes the client is allowed, none of OpenID Connect's: those are about a person. Without `scope`, the token carries every scope the client is allowed that a resource server defines.
- **`resource`**, when given, names one resource server of the tenant, and every scope must be one it defines. Without it, the token is for every resource server that defines one of the scopes. A scope no resource server defines is `invalid_scope`, and an unknown resource is `invalid_target`.
- **The access token** has the client's identifier as `sub` and `client_id`, and no `auth_time`. **No refresh token** is issued: the client can always authenticate again.
- **A client bound to a principal** gets a token whose `sub` is the principal and which carries `principal_kind`, and only while the principal may act; otherwise the answer is `invalid_client` ([clients that act as a workload](#clients-that-act-as-a-workload)).

### Token exchange

Issue-95. With `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, an agent's client exchanges a token a person gave it for one it holds on the person's behalf ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693), [Decision 0034](../../decisions/0034-token-exchange.md)).

| Parameter | |
|---|---|
| `subject_token` | Required: the person's access token, or one an earlier exchange made for a person |
| `subject_token_type` | Required: `urn:ietf:params:oauth:token-type:access_token` |
| `actor_token` | Required: an access token of the agent, issued to the client asking, with client credentials |
| `actor_token_type` | Required with `actor_token`: `urn:ietf:params:oauth:token-type:access_token` |
| `audience` or `resource` | Required, one of them, once: the audience of a resource server of the tenant the new token is for |
| `scope` | Optional: the scopes asked for |
| `requested_token_type` | Optional: only `urn:ietf:params:oauth:token-type:access_token` |

The checks, in order:

1. **The client** must be allowed the grant: a confidential client bound to an agent ([clients that act as a workload](#clients-that-act-as-a-workload)). Otherwise `unauthorized_client`; a client whose agent may not act is `invalid_client`, as for client credentials.
2. **The request** must name the two tokens with their types, and one audience: otherwise `invalid_request`, or `invalid_target` without an audience. Another token type than an access token is `invalid_request`.
3. **The actor token** must pass the checks of [UserInfo](#userinfo) up to `exp`, come with its certificate when it is [bound to one](#certificate-bound-access-tokens), be [in force](#the-register-of-access-tokens), be issued to the client asking, name its agent in `sub` with `principal_kind` `agent`, and carry no `act`. Otherwise `invalid_request`.
4. **The subject token** must pass the same checks, its certificate included, be in force, and be about a person: no `principal_kind`, a `sub` that is not a client, a record in the register that names a grant, whose person may still sign in and, when the grant names an [organization](#the-organization-of-a-sign-in), is still a member of it. Otherwise `invalid_request`. The person is the grant's, never read from the `sub`, which for a token of a [pairwise client](#pairwise-subject-identifiers) is no user identifier.
5. **The chain**: the subject token's `act`, read as far as the bound and no further, holds at most two actors, so that the new chain holds at most three. Otherwise `invalid_request`.
6. **The policy**: one of the client's exchange rules pairs one of the subject token's audiences with the audience asked. Otherwise `invalid_target`, and so is an audience that is no resource server of the tenant.
7. **The scopes** asked must each be held by the subject token, allowed to the client and defined by the audience's resource server; without `scope`, the token carries every scope that meets all three. A scope that is not, or none left, is `invalid_scope`. OpenID Connect's scopes are never exchanged.
8. **The details**, from Issue-197: the subject token's `authorization_details` whose type belongs to the audience's resource server and is allowed to the client; `authorization_details`, when given, must be [covered](#narrowing) by them, otherwise `invalid_authorization_details`. The new token carries them.

The new access token:

- `sub` is the subject token's `sub`, unchanged: the person as the client they gave the token to knows them, their user identifier or a [pairwise identifier](#where-a-pairwise-identifier-goes). `client_id` is the agent's client, `aud` the audience asked, `scope` the scopes above;
- `act` is `{"sub": "<agent>", "principal_kind": "agent"}`, with the subject token's own `act` inside it as `act`: the newest actor outermost ([RFC 8693, section 4.1](https://www.rfc-editor.org/rfc/rfc8693#section-4.1));
- `auth_time`, `acr` and `amr` are the subject token's, when it has them: they say how the person signed in;
- `org_id` is the organization of the subject token's grant, when it names one; `groups` never appears, since the `groups` scope is one of OpenID Connect's and is not exchanged, and neither does any [mapped claim](#what-mappers-apply-to);
- it lives the client's access token lifetime, or until the subject token expires if that comes first;
- it carries `cnf` when the agent's client asks for [certificate-bound access tokens](#certificate-bound-access-tokens), with the certificate of the exchange request;
- its record in the register names the subject token as its **parent**, the parent's grant and refresh token family, and the agent as its principal. It is in force only while all of them stand: revoking the person's token, ending their grant, deprovisioning them or disabling the agent stops it at once.

The answer is as for any token, with `issued_token_type` `urn:ietf:params:oauth:token-type:access_token`, and never a refresh token or an ID token.

### The answer

```json
{
  "access_token": "eyJ…",
  "token_type": "Bearer",
  "expires_in": 300,
  "scope": "openid orders:read",
  "refresh_token": "Vt3…"
}
```

- **Caching:** the answer carries `Cache-Control: no-store` and `Pragma: no-cache`.
- **Errors:** they are JSON with `error` and `error_description` ([RFC 6749, section 5.2](https://www.rfc-editor.org/rfc/rfc6749#section-5.2)).
- **Refresh token:** `refresh_token` is there when one was issued: with a code, for a client allowed the `refresh_token` grant, and at every refresh.
- **ID token:** `id_token` is added when the scopes hold `openid`, as [the ID token](#the-id-token) says.
- **Token type:** `token_type` is `DPoP` for an access token bound to a key by a [proof](#dpop), and `Bearer` otherwise.
- **Authorization details:** `authorization_details` is added when the access token carries [details](#in-the-tokens), the same ones (Issue-197).

### Events

| Event type | When |
|---|---|
| `oauth.access_token_issued` | An access token was issued for a person. It carries the client, the grant, the user, the token's `jti` and when it expires, never the token |
| `oauth.token_exchanged` | An agent exchanged a person's token. It carries the client, the person, every actor of the new token from the newest to the oldest, the audience, the new token's `jti` and when it expires. The agent is the actor of the record |
| `oauth.client_access_token_issued` | An access token was issued with client credentials. It carries the client, the principal it acts as when it is bound to one, the token's `jti` and when it expires |
| `oauth.refresh_token_family_started` | A family started with a code. It carries the family, the grant, the client, the user and whether it is for offline access |
| `oauth.refresh_token_rotated` | A family moved to the generation it carries |
| `oauth.refresh_token_family_revoked` | A family was revoked. It carries the family, the grant, the client and the reason: `refresh_token_reused` or `other_client` |

No event carries a token or its hash.

### Ports

| Port | Purpose |
|---|---|
| `ClientAssertionStore` | Remember a client assertion's `jti`, or the hash of a JWT-SVID, until it expires. It answers whether this was the first time, so that of two requests with the same assertion at the same moment exactly one goes on |
| `TrustDomainService` | Finds the tenant's trust domain of a name, with its bundle, to check a JWT-SVID or a forwarded identity; from the keys context |
| `CertificateCheck` | Reads the URIs and DNS names of a forwarded certificate, and says whether it has a path to an authority of a bundle at a given time, through no intermediate holding one of the withdrawn keys given. The cryptography adapter implements it with `rustls-webpki` and `x509-parser`, through `check_path`, which reads the URI constraints of the authority the path ends at itself |
| `RefreshTokenStore` | Start a family with its first token; find a token's family and generation by the token's hash; move a family one generation only from the generation named, with the next token; revoke a family |
| `PersonStanding` | Whether a session of the person is still active, whether the person may still sign in, and whether a principal is a service account or an agent that may act. The server implements it over the session and identity contexts |
| `SecretBox` | Seals and opens a family's secret, from the kernel |
| `SignatureVerifier` | Checks a client's assertion, from the kernel |
| `ClientKeySets` | The keys [at a client's address](#keys-at-the-clients-address), to check its assertion; given with `with_client_key_sets`. Without it, a client with an address has no keys, and its assertions are refused |
| `KeyService` | Signs the access token with the tenant's active key, from the keys context |
| `JsonWebEncryption` | Encrypts an ID token to the client's key ([encrypted answers](#encrypted-answers)), from the kernel; given with `with_encryption` on the token and UserInfo services. Without it, a client that asks for encrypted answers is answered `server_error`, or `500` at UserInfo, never unencrypted |
| `DpopProofStore` | Remember a [DPoP](#dpop) proof's `jti` with its key's thumbprint until it expires. It answers whether this was the first time, as `ClientAssertionStore` does. Given, with the verifier, the digest and the clock, as `DpopProofs`, through `with_dpop_proofs` on the token and UserInfo services; without it every proof is refused |

### Storage

`oauth.client_assertion` holds `tenant_id`, `client_id`, `jti` and `expires_at`, with the tenant, the client and the `jti` as primary key. For a JWT-SVID, `jti` holds `jwt-svid:` followed by the SHA-256 of its first two parts in base64url, so that it can never be taken for the `jti` of an assertion. It is a tenant table under row-level security, and its client is referenced with the tenant, so its rows go when the client goes.

`oauth.dpop_proof` holds `tenant_id`, `key_thumbprint` (32 bytes), `jti` and `expires_at`, with the tenant, the thumbprint and the `jti` as primary key: the [DPoP](#dpop) proofs seen while they can still be accepted (migration 0128). It references nothing, since a proof at UserInfo names no client, is a tenant table under row-level security, and is indexed on `expires_at` for the worker's removal.

| Table | Holds |
|---|---|
| `oauth.refresh_token_family` | `tenant_id`, `id`, `grant_id`, `client_id`, `user_id`, `session_id`, `scopes`, `audiences`, `offline`, `signed_in_at`, `methods`, the sealed family secret as `sealed_secret`, `generation`, `current_hash` (32 bytes), when the last move happened as `moved_at`, the scopes and resource that move asked for, and its [details](#narrowing) as `moved_authorization_details` (null when it asked for none; migration 0203), `status` (`active` or `revoked`), `created_at`, `expires_at`, `idle_seconds`, `last_used_at`, `revoked_at`, `revocation_reason`, `certificate_thumbprint` (32 bytes, or null), the certificate a [public client's family is bound to](#certificate-bound-access-tokens) (migration 0082), and `dpop_key_thumbprint` (32 bytes, or null), the key a public client's family is [bound to by DPoP](#dpop) (migration 0128) |
| `oauth.refresh_token` | `tenant_id`, `token_hash` (32 bytes, the key with the tenant), `family_id`, `generation`, `issued_at`: every token a family has had, so that any earlier one is known as reuse |

Both are tenant tables under row-level security. A family references its grant and its client with the tenant, and a token its family. They hold hashes and a sealed secret, never a token.

## Revocation, introspection and metadata

Issue-58 lets a client end a token before it expires, at the revocation endpoint ([RFC 7009](https://www.rfc-editor.org/rfc/rfc7009)), and lets a client ask whether a token is still good, at the introspection endpoint ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)). Issue-149 lets the client ask for that answer signed ([RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)). The discovery document names both endpoints.

### The register of access tokens

An access token is a signed JSON Web Token that a resource server can check by itself, so Hodor cannot take one back from a resource server that never asks. What Hodor can do is keep, for every access token it issues, whether it is still **in force**. This is the deny-list of `jti` that [Decision 0004](../../decisions/0004-token-formats.md) names, kept the other way round: an access token is recorded when it is issued, and is in force only while its record says so.

**The record** holds the token's `jti`, the client it was issued to, the grant it was issued under (none for [client credentials](#client-credentials)), the refresh token family it came from (none for a code or client credentials), the principal it was issued for (only for a [client that acts as a workload](#clients-that-act-as-a-workload), for [token exchange](#token-exchange), and for [the JWT bearer grant](#the-access-token-of-an-assertion), where it is a person or a workload), the token it was exchanged from (its parent, only for token exchange), the issuer of the assertion it was issued for (only for the JWT bearer grant), when it expires, and whether and why it was revoked. The token itself is never stored.

**An access token is in force** when:

- its record exists and is not revoked;
- the grant it was issued under, if any, is active;
- the refresh token family it came from, if any, is active;
- the principal it was issued for, if any, is a service account or an agent that may act, or, for the JWT bearer grant, a person who may sign in, asked of `PersonStanding` each time;
- the issuer of the assertion it was issued for, if any, is still named by the tenant: removing the issuer removes the record;
- the token it was exchanged from, if any, is in force itself.

A token without a record is not in force. That holds for a record removed with its client or grant, and for one removed after the token expired.

**Who asks.** Introspection and UserInfo ask, and refuse a token that is not in force; so do the Authorization API and the SCIM server, through the resource access use case. A resource server that checks tokens by itself keeps accepting a revoked token until it expires, five minutes by default. Decision 0004 accepts that window, and a resource server that wants none introspects.

**Cleanup.** The worker removes records whose token has expired, with [the other cleanup jobs](../../operations/deployment.md#cleanup).

### The requests

Both endpoints answer `POST` with a form only, at `{issuer}/oauth2/revoke` and `{issuer}/oauth2/introspect`.

| Parameter | |
|---|---|
| `token` | Required: the token the request is about |
| `token_type_hint` | Optional: `access_token` or `refresh_token`. It is a hint and nothing more. A token not found as the hint says is looked for as the other kind ([RFC 7009, section 2.1](https://www.rfc-editor.org/rfc/rfc7009#section-2.1)), and any other value is ignored |

The rules of the request:

- **Reading the form:** a parameter given twice is `invalid_request`, and so is a body that is not a form.
- **The client:** it proves who it is exactly as at the token endpoint: one method only, its registered method, the same checks, and `invalid_client` with status `401`. An assertion's `aud` may also be the address of the endpoint it is sent to, besides the issuer and the token endpoint; a JWT-SVID's is the issuer alone, as at the token endpoint.
- **`Accept`:** read by introspection alone, to know whether the caller asks for a [signed answer](#signed-introspection-answers). It never refuses a request.
- **Errors:** they are JSON with `error` and `error_description`, even for a caller that asked for a signed answer. No answer is kept by a cache: they carry `Cache-Control: no-store` and `Pragma: no-cache`.

### Revocation

**Who may revoke.** Any client of the tenant, a public one included with its `client_id` alone. RFC 7009 lets a public client revoke its own tokens, and a stolen `client_id` lets nobody revoke anything but that client's tokens.

**What a revocation does:**

| The token is | What is done |
|---|---|
| A refresh token issued to the client | Its family is revoked, with the reason `revoked_by_client`, and its grant with it. With the grant goes every access token issued under it, as RFC 7009 says a server should: a client that ends a refresh token ends what came of it |
| An access token issued to the client, with a good signature and not expired | Its record is revoked, with the reason `revoked_by_client`. The refresh token of its grant stays: RFC 7009 leaves this to the server, and a client that wants both revokes the refresh token |
| Unknown, malformed, expired, already revoked, of another client or of another tenant | Nothing |

**The answer** is `200` with an empty body, whatever was done. RFC 7009 would let Hodor refuse a token of another client, but such a refusal would tell the client that the token exists. A refresh token presented here by another client does not revoke its family either, unlike at the token endpoint. Otherwise any client could end the tokens of every other.

### Introspection

**Who may introspect.** A confidential client: one that proves who it is with a secret, an assertion or [an identity forwarded by a proxy](#an-identity-forwarded-by-a-proxy). A public client is answered `invalid_client` with status `401`. It proves nothing, and introspection tells about tokens.

**What a caller may learn about:**

- an access token issued to the caller itself;
- an access token whose audience holds the audience of the resource server of the caller's application. An application has at most one resource server, and its clients introspect the tokens meant for it;
- a refresh token issued to the caller itself.

Any other token is answered as not active.

**An access token is active** when:

- it passes the checks of [UserInfo](#userinfo) up to `exp`: shape, header, a key the tenant publishes, the signature, the issuer and the expiry. Audience and scope are not asked for: they are part of the answer;
- it is [in force](#the-register-of-access-tokens).

**A refresh token is active** when:

- it is found by its hash, and is the newest of its family. A token that was rotated is not active, even within the retry window;
- its family is active, before its absolute lifetime and used within its idle time;
- its grant is active;
- the person may still sign in, and, without `offline_access`, the session is still active.

**Introspection changes nothing.** It never revokes, not even for a refresh token presented by another client.

**The answer** to a token that is not active, or that the caller may not learn about, is exactly `{"active": false}`, never more. An active token is answered:

| Member | For an access token | For a refresh token |
|---|---|---|
| `active` | `true` | `true` |
| `scope` | Its scopes | The scopes of its family |
| `client_id` | The client it was issued to | The client it was issued to |
| `sub` | Its `sub` | The person, as the client knows them: their user identifier, or the [pairwise identifier](#pairwise-subject-identifiers) of the client's sector |
| `aud` | Its `aud` | The issuer, to whom a refresh token is presented |
| `iss` | The issuer | The issuer |
| `exp` | Its `exp` | The earlier of the end of its family's absolute lifetime and of its idle time |
| `iat` | Its `iat` | When this token was issued |
| `token_type` | `Bearer` | `refresh_token` |
| `principal_kind` | Its `principal_kind`, when it has one | Never |
| `act` | Its `act`, when it has one | Never |
| `authorization_details` | Its [details](#in-the-tokens), when it has any: all of them to the client it was issued to, and to a resource server only those of its own types (Issue-197) | The details of its grant, when it has any |
| `cnf` | Its `cnf`, when it is [bound to a certificate](#certificate-bound-access-tokens) or [to a key](#dpop), for the resource server to compare with the certificate its caller presented, or with the key of its caller's proof. Introspection does not compare it with its own request | Never: only a public client's refresh tokens are bound, and a public client may not introspect |

No [mapped claim](#what-mappers-apply-to) is answered: a resource server that wants one reads it from the token.

### Signed introspection answers

Issue-149. A caller that sends `Accept: application/token-introspection+jwt` is answered with a JSON Web Token signed by the tenant ([RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)), which it can keep as evidence of what it was told, or pass on, and which anyone checks with [the tenant's published key set](keys.md#the-published-key-set) ([Decision 0094](../../decisions/0094-signed-introspection-answers.md)).

**When.** The answer is signed when `Accept` names `application/token-introspection+jwt` with a weight other than zero, whatever else it names, `application/json` included; media types are compared without regard to case. Every other request is answered JSON, as above: without `Accept`, with `*/*`, with `application/json` or with a type Hodor does not offer, and whatever algorithm the caller's administrator chose. No request is refused for its `Accept`.

| Part | Value |
|---|---|
| `Content-Type` | `application/token-introspection+jwt` |
| Header | `typ` `token-introspection+jwt`, `alg` the caller's introspection algorithm, `kid` the key version that signed |
| `iss` | The tenant's issuer |
| `aud` | The caller's `client_id`, as a string: the client that proved who it is at the endpoint |
| `iat` | When the answer was made, in seconds |
| `token_introspection` | The JSON answer, member for member, made by the same code: `{"active": false}` for a token that is not active or that the caller may not learn about, and the members of the table above for an active one |

- **Nothing else at the top.** No `exp`, `sub` or `jti`, as RFC 9701 recommends of the first two: the answer is about a moment, which `iat` names, and a library that checks an access token or an ID token refuses it for lacking them. `typ` sets it apart from every other token Hodor signs: an access token says `at+jwt`, a logout token `logout+jwt`, and an ID token, a signed UserInfo answer and the end-session endpoint's hint say `JWT` or nothing, so none can be read as another.
- **The same rules as the JSON answer.** What the caller may learn about is decided first, and only then is the answer signed: a token of another client, of another resource server or of another tenant is `{"active": false}` inside a token signed by the caller's own tenant, with `aud` the caller.
- **Signed with the tenant's active key of the caller's introspection algorithm**, `introspection_signed_response_alg` ([clients](#clients)), by the [keys context](keys.md). A tenant without a key of that algorithm gets one at once, as for [an ID token](#the-id-token). A client held to the [FAPI 2.0 Security Profile](#security-profiles) has `PS256`, `ES256` or `EdDSA`, checked when it is saved and at every request.
- **Errors are not signed.** A refused request is answered JSON, as every refusal of the endpoint: `invalid_request`, `invalid_client`, `unauthorized_client`, `server_error`.
- **Never unsigned in place of signed.** When the answer cannot be signed, the key provider unreachable for example, the answer is `500` with `server_error`, and no JSON answer is given instead.
- **Kept by no cache**, with `Cache-Control: no-store` and `Pragma: no-cache`, as every answer of the endpoint.
- **Encrypted for a caller that asks for it.** A caller that chose `introspection_encrypted_response_alg`, and `introspection_encrypted_response_enc` or `A128CBC-HS256`, gets the signed answer nested in a JSON Web Encryption to a key of its own, `cty` `JWT`, as RFC 9701, section 5, says: signed first, then encrypted, still `application/token-introspection+jwt` ([encrypted answers](#encrypted-answers), Issue-152). When it cannot be encrypted, because no key of the caller fits, the answer is `500` with `server_error`, never the signed answer alone and never the JSON one. A caller that does not ask for a JSON Web Token is answered JSON, as above, whatever it chose.

A resource server that keeps signed answers checks their age itself, through `iat`: a signed `"active": true` remains true of the moment it names after the token is revoked.

### Limits

Issue-159. The token, pushed request, backchannel authentication, revocation, introspection, authorization and registration endpoints are each a limited endpoint of [limits on requests](tenant.md#limits-on-requests), counted per address, per client and per tenant in fixed windows of one minute, across every server of an installation ([Decision 0105](../../decisions/0105-limits-on-requests.md)). The tenant context owns the bounds and their counters, which the OAuth context does not depend on: `protocol-http` counts the request before it reaches the OAuth context's use cases.

- **Before any work.** A request past a bound is answered `429` before the client is authenticated: no secret is hashed, no assertion's signature checked, no code, token or request object read, nothing stored but the counter. A refused request does nothing.
- **The client is the one the request names**, before it proves anything: the user of `Authorization: Basic`, else `client_id` in the form or the query, else the `sub` of a `client_assertion`, read without checking its signature. At the management of a registration it is the client of the path. A request that names none is counted per address and per tenant only.
- **The answer** is `429` with `Retry-After`, `RateLimit-Policy` and `RateLimit`, and the JSON of OAuth, `{"error": "temporarily_unavailable", "error_description": "…"}`, not kept by any cache, from every endpoint but the authorization endpoint. The authorization endpoint answers a problem document with the code `request.too_many_requests`, to the browser, without redirecting: the redirect address is not checked before the limit, and a redirect to an address that was not checked is never made. Every answer of these endpoints, admitted or refused, carries `RateLimit-Policy` and `RateLimit` ([the answer](tenant.md#the-answer)).
- **The registration endpoint counts every request**, whatever its outcome, so that refused registrations are bounded too, and every request to the management of a registration, per its client. Its ten registrations a minute from one address ([bounds of registration](#bounds-of-registration)) stay beside these.

What a limit stops here is load, and an endpoint used to probe: secrets, codes and refresh tokens are 256 bits, and an assertion is signed and used once, so guessing is not what it bounds.

### Events

| Event type | When |
|---|---|
| `oauth.access_token_revoked` | An access token was revoked: by its client, with the reason `revoked_by_client`, or with its workload, `workload_disabled` or `workload_deleted`. It carries the client, the token's `jti` and the reason, never the token |

Revoking a refresh token records `oauth.refresh_token_family_revoked` and `oauth.grant_revoked` with the reason `revoked_by_client`.

### Ports

| Port | Purpose |
|---|---|
| `AccessTokenRecordStore` | Record an access token when it is issued; find a record by `jti`; revoke a record; revoke every record of a principal that is not revoked yet; remove the records of tokens that expired |
| `RefreshTokenStore` | Also finds a family by its identifier, to tell whether an access token that came from it is still in force |
| `KeyService` | Lists the tenant's published keys, to check an access token; signs a [signed introspection answer](#signed-introspection-answers), making a key of the caller's algorithm when the tenant has none |

### Storage

`oauth.access_token` holds `tenant_id`, `token_id` (the `jti`), `client_id`, `grant_id`, `family_id`, `principal_id`, `parent_token_id` (the token it was exchanged from, referenced with the tenant, so that a record goes with its parent), `expires_at`, `revoked_at` and `revocation_reason`, with the tenant and the `jti` as primary key, and an index on the tenant and the principal for revoking a workload's tokens. It is a tenant table under row-level security. It references its client, its grant and its family with the tenant, so a record goes when they go, and the token with it.

## Calls from a browser on another origin

Issue-160 ([Decision 0106](../../decisions/0106-the-origins-of-a-client.md)). A program running in a browser on an origin of its own calls the token endpoint, the revocation endpoint and UserInfo directly, and reads their answers, when the answers carry the cross-origin headers of the [Fetch standard](https://fetch.spec.whatwg.org/#http-cors-protocol). Hodor sends them to the origins its clients registered, and to no other.

### Which origins

An origin is answered at an endpoint of a tenant when **an enabled client of an enabled application of that tenant** lists it among its [allowed origins](#allowed-origins). The `Origin` the browser sent is compared byte for byte with the stored origins, which are kept as a browser writes them; `null`, which a browser sends from a sandboxed frame or a file, never matches. A disabled client's origins stop counting at once, and a tenant never answers an origin that only another tenant's client registered.

The check is the tenant's, not the client's. A preflight, below, names no client, and once it is let through, the request that follows carries no credential of the browser: no cookie and no certificate for mutual TLS, since Hodor never sends `Access-Control-Allow-Credentials`. A page can therefore read only what its own request earned with the code and verifier, the refresh token or the access token it already holds, whichever client they belong to.

### The endpoints

| Endpoint | Methods | Answered to a registered origin |
|---|---|---|
| Token, `/tenants/{slug}/oauth2/token` | `POST` | Yes |
| Revocation, `/tenants/{slug}/oauth2/revoke` | `POST` | Yes |
| UserInfo, `/tenants/{slug}/oauth2/userinfo` | `GET`, `POST` | Yes |
| Discovery, `/tenants/{slug}/.well-known/openid-configuration` and `/tenants/{slug}/.well-known/oauth-authorization-server` | `GET` | To any origin, `Access-Control-Allow-Origin: *`: the document is the same for everyone |
| The key set, `/tenants/{slug}/oauth2/jwks` | `GET` | To any origin, `Access-Control-Allow-Origin: *`: public keys, which a page may use to check an ID token itself |
| Introspection, pushed requests, backchannel authentication, registration | — | Never: they are called by servers |

The same holds at the [endpoints for mutual TLS](#the-endpoints-for-mutual-tls).

### The preflight

A browser asks before a request it would not send on its own: one that sends `Authorization`, as every call to UserInfo with a bearer token does, or `DPoP`. The preflight is an `OPTIONS` request with `Origin` and `Access-Control-Request-Method`. Hodor answers it `204` before the endpoint's handler, having read only whether the origin is registered: no client is looked up by its identifier, nothing is authenticated and no secret is hashed.

| Header | To a registered origin | To any other |
|---|---|---|
| `Access-Control-Allow-Origin` | The origin, as sent | Absent |
| `Access-Control-Allow-Methods` | `POST`, or `GET, POST` at UserInfo | Absent |
| `Access-Control-Allow-Headers` | `Authorization, Content-Type, DPoP` | Absent |
| `Access-Control-Max-Age` | `600`: the browser asks again after ten minutes at most | Absent |
| `Vary` | `Origin` | `Origin` |

An `OPTIONS` request without `Access-Control-Request-Method` is not a preflight, and is answered as the endpoint answers any method it does not take.

### The answer

An answer to a request that sent a registered `Origin`, whatever its status, tokens or a refusal, carries:

| Header | Value |
|---|---|
| `Access-Control-Allow-Origin` | The origin, as sent |
| `Access-Control-Expose-Headers` | `WWW-Authenticate, DPoP-Nonce`, so that the page reads UserInfo's challenge and the nonce a DPoP proof must carry |
| `Vary` | `Origin` |

An answer to another origin carries `Vary: Origin` and none of the others: the browser keeps it from the page. A request without `Origin`, as a server sends, is answered exactly as before. `Access-Control-Allow-Credentials` is never sent.

### Ports

| Port | Purpose |
|---|---|
| `ClientStore` | Finds the tenant's clients that list an origin, enabled or not |
| `ApplicationStore` | Whether their applications are enabled |

The HTTP layer runs the check for the three endpoints, before their handlers, through the use case "Is an allowed origin" of the application service.

## OpenID Provider

Issue-59 makes Hodor an OpenID Provider ([OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)): a client that asks for the scope `openid` learns who signed in from an ID token, reads the person's claims at UserInfo, and finds everything it needs in the tenant's discovery document. Logout initiated by the relying party is [its own section](#logout-initiated-by-the-relying-party). The sequence is [sequence 3](../../protocols/sequences.md#3-openid-provider).

### The ID token

When the scopes of a code hold `openid`, the token endpoint answers with an `id_token` beside the access token. The ID token that comes through the browser with `id_token` and `code id_token` is the same token, with the differences [the ID token through the browser](#the-id-token-through-the-browser) gives. It is a JSON Web Token signed by the [keys context](keys.md) with the tenant's active key of the client's ID token algorithm, and it lives the client's ID token lifetime (five minutes unless changed, never more than `TokenPolicy::LONGEST_SIGNED_LIFETIME`).

**Which algorithm.** A client's ID tokens are signed with `ES256`, the algorithm Hodor signs with unless told otherwise ([Decision 0004](../../decisions/0004-token-formats.md)), or with the one an administrator chose for the client among those Hodor offers ([Decision 0008](../../decisions/0008-cryptography.md)):

| Algorithm | Key | For |
|---|---|---|
| `ES256` | ECDSA on P-256 with SHA-256 | The default |
| `RS256` | RSA of 2048 bits, PKCS#1 version 1.5 padding, SHA-256 | OpenID Connect Discovery requires every OpenID Provider to offer it for ID tokens, and some relying parties understand nothing else |
| `PS256` | RSA of 2048 bits, PSS padding, SHA-256, a key of its own | Relying parties held to FAPI, which accepts `PS256` or `ES256` and never `RS256` |
| `EdDSA` | Ed25519 ([RFC 8037](https://www.rfc-editor.org/rfc/rfc8037)) | Relying parties that prefer it; FAPI 2.0 accepts it |

OpenID Connect Registration makes `RS256` the default for a client that names none, while Hodor keeps `ES256`, a choice the specification leaves to the provider ("SHOULD"). **A client that names another algorithm cannot be saved**: `none`, the shared-secret algorithms, `ES384`, `RS512` or any other name is refused with `oauth.client_id_token_algorithm_invalid`, by the administration interface and the command-line tool alike, before anything is stored. Each of the four is one every tenant can sign with: both key providers make keys of each ([the key provider](keys.md#the-key-provider)), and a tenant that has never signed with one has no such key until the first ID token a client asks for with it makes the key at once, through `KeyService::ensure_active` (see [the keys context](keys.md#rotation)); from then on the key rotates like the default. The published key set names a key of every one of them before any token is signed with it. The access token is always signed with `ES256`, and a [logout token](#the-logout-token) with the client's ID token algorithm.

| Part | Value |
|---|---|
| Header | `alg` the client's ID token algorithm, `typ` `JWT`, `kid` the key version that signed |
| `iss` | The tenant's issuer |
| `sub` | The person's user identifier, the same for every public client of the tenant; for a [pairwise client](#pairwise-subject-identifiers), the pairwise identifier of its sector |
| `aud` | The client's identifier, alone |
| `iat`, `exp` | When it was issued, and that plus the client's ID token lifetime |
| `auth_time` | When the person signed in. Always present, so a client that [requires it](#defaults-for-a-sign-in) always has it |
| `nonce` | The `nonce` of the authorization request, exactly as it was sent. Left out when the request had none |
| `acr` | The level the sign-in reached, as the code says ([assurance and step-up](#assurance-and-step-up)). Left out when it reached no level of the tenant |
| `amr` | The methods of the sign-in, as the next section says. Left out when none of them has a name in RFC 8176 |
| `at_hash` | The base64url of the left half of the hash of the access token, so that the client can tell the two belong together. The hash is the one the ID token's algorithm names: SHA-256 for `ES256`, `RS256` and `PS256`, and SHA-512 for `EdDSA` on Ed25519, as OpenID Connect Core's second set of errata says and the conformance suite checks |
| `org_id` | The [organization of the sign-in](#the-organization-of-a-sign-in), as in the access token. Left out when the request named none |
| `sid` | The identifier of the session the person signed in with: a UUID that names the session, never its token, or for a [pairwise client](#pairwise-subject-identifiers) the pairwise identifier of the session for its sector. [Logout](#logout-initiated-by-the-relying-party) uses it to know whether an ID token names the browser's current session, and the [logout token](#the-logout-token) carries the same value when the session ends |

`azp` is not added: the audience is always the one client, and OpenID Connect asks for `azp` only when it is not.

**Encrypted.** A client that chose `id_token_encrypted_response_alg` gets the signed ID token encrypted to a key of its own, wherever an ID token is answered ([encrypted answers](#encrypted-answers)).

**The person's claims are in the ID token only when asked for.** OpenID Connect returns the claims of the `profile`, `email`, `address` and `phone` scopes from UserInfo whenever an access token is issued as well ([section 5.4](https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims)), and the token endpoint always issues one. Only the response type `id_token` issues none, and its ID token then holds the claims of the scopes ([the ID token through the browser](#the-id-token-through-the-browser)). A client that wants the person's name or address reads UserInfo with the access token, which keeps personal data out of a token that a browser may hold unless the client asks otherwise. It may: a claim asked for the ID token through [the `claims` parameter](#the-claims-parameter) is added under its own name after the claims above, when a consented scope covers it and it fits the bound. An administrator may also put a claim into a client's ID tokens with a [claim mapper](#claim-mappers) that names the ID token, the person's [standard claims](identity.md#standard-claims) included, under a name of the tenant's own; it is added last.

### Methods and assurance

A session records the methods of its sign-in by Hodor's own names, such as `password` and `totp`. The ID token names them as [RFC 8176](https://www.rfc-editor.org/rfc/rfc8176) does:

| Hodor's method | `amr` | Kind of factor |
|---|---|---|
| `password` | `pwd` | Something the person knows |
| `totp` | `otp` | Something the person has |
| `hotp` | `otp`. Issue-190 | Something the person has |
| `recovery_code` | `otp`: a code that is good once. RFC 8176 has no closer name | Something the person has |
| `webauthn` | `pop`: proof that the person holds a key. Whether the key is in hardware is not known, so neither `hwk` nor `swk` is claimed | Something the person has |
| `passkey` | `pop` and `user`: a key the person holds, unlocked by their fingerprint, face or code | Two factors in one gesture |
| `external` | Nothing: Hodor did not see how the identity provider signed the person in | Something the person knows, as [the authentication context](authentication.md#what-a-sign-in-must-reach) counts it |
| `email_code` | `otp`: a code that is good once, sent to the person's mailbox | Something the person knows, as [the authentication context](authentication.md#signing-in-with-a-code-or-a-link-by-email) counts the mailbox |
| `email_link` | Nothing: RFC 8176 has no name for a link | The same as `email_code` |
| `text_message` | `sms`: confirmation by a text message to a number the person registered. Issue-190 | Something the person has, never phishing-resistant ([codes by text message](authentication.md#codes-by-text-message)) |
| `text_message_code` | `sms`. Issue-190 | Something the person knows, as the authentication context counts the alternative |
| `enrollment` | Nothing: RFC 8176 has no name for a factor put in use during the sign-in | Something the person has, as [the authentication context](authentication.md#enrolling-a-second-factor-during-a-sign-in) counts it |

`mfa` is added when the sign-in proved two kinds of factor: something known and something held, or a passkey. The kinds are those of the authentication context's one table, which also decides the `acr` below, so that `amr` and `acr` never disagree: a sign-in through an identity provider followed by a code of an authenticator application is `otp` and `mfa`, and reaches the multi-factor level. Each value appears once, in a fixed order: `pwd`, `otp`, `sms`, `pop`, `user`, `mfa`.

`acr` names the strongest [assurance level](tenant.md#assurance-levels) of the tenant that the sign-in reached. Every tenant starts with two:

| `acr` | Requirement |
|---|---|
| `urn:hodor:acr:single-factor` | `single_factor` |
| `urn:hodor:acr:mfa` | `multi_factor` |

A tenant may rename them, leave out the first, and add a level for `phishing_resistant`. The `acr` is chosen when the code is issued, from the methods it carries, and the ID token and the access token say the same. A request's `acr_values` decides what the person is asked for ([assurance and step-up](#assurance-and-step-up)); the token says what was reached, which is never less than what was asked.

### UserInfo

UserInfo is at `/tenants/{slug}/oauth2/userinfo` and answers `GET` and `POST` ([section 5.3](https://openid.net/specs/openid-connect-core-1_0.html#UserInfo)). The access token comes in one of two ways:

- **In the `Authorization` header** as `Bearer` ([RFC 6750, section 2.1](https://www.rfc-editor.org/rfc/rfc6750#section-2.1)), with either method.
- **In the `Authorization` header** as `DPoP`, with a proof of its key in the `DPoP` header (Issue-144, [RFC 9449, section 7](https://www.rfc-editor.org/rfc/rfc9449#section-7)), with either method: the way, and the only way, for a token [bound to a key](#dpop). The proof is checked as [DPoP](#dpop) says, with `htu` the address of UserInfo, `htm` the request's method and `ath` the hash of the token, before the token is read.
- **In a form body** (Issue-125, [RFC 6750, section 2.2](https://www.rfc-editor.org/rfc/rfc6750#section-2.2)): a `POST` whose `Content-Type` is `application/x-www-form-urlencoded`, with the token as `access_token`. The body of a `GET`, and of a `POST` of another type, is not read. Other parameters of the form are ignored.

A token in the query is not read ([section 2.3](https://www.rfc-editor.org/rfc/rfc6750#section-2.3) leaves it to the server, and an address with a token ends up in logs). A request that sends the token both ways, or `access_token` more than once, is answered `400` with `WWW-Authenticate: Bearer error="invalid_request"`: RFC 6750 forbids a client more than one way in a request ([section 2](https://www.rfc-editor.org/rfc/rfc6750#section-2)), and naming that error for it ([section 3.1](https://www.rfc-editor.org/rfc/rfc6750#section-3.1)). A token read from the form is checked exactly as one read from the header.

The token is checked before anything is read:

| Check | Refused when |
|---|---|
| Shape | It is not a compact JSON Web Signature, or its header or claims are not JSON objects |
| Header | `typ` is not `at+jwt`, or `alg` is not `ES256` |
| Key | `kid` is not a key version the tenant publishes, so a token of another tenant is refused here |
| Signature | It does not verify |
| `iss` | It is not this tenant's issuer |
| `aud` | It does not hold the issuer |
| `exp` | It has passed |
| Certificate | Its `cnf` holds `x5t#S256`, and the request came with no certificate, or with one of another thumbprint ([certificate-bound access tokens](#certificate-bound-access-tokens)) |
| Key | Its `cnf` holds `jkt`, and the request did not present it as `DPoP` with a proof of that key; or it holds no `jkt` and was presented as `DPoP`; or its `cnf` holds neither member that reads ([DPoP](#dpop)) |
| Scope | `scope` does not hold `openid` |
| Person | The token's record names no grant, or the grant's person does not exist, is not a person, or is not active. The person is the grant's, not read from `sub`, which for a [pairwise client](#pairwise-subject-identifiers) is no user identifier. A workload's token never reads UserInfo: client credentials never carry `openid` |

After these checks the token must still be [in force](#the-register-of-access-tokens): not revoked, and its grant and its refresh token family still active.

A token that fails any check but the scope is answered `401` with `WWW-Authenticate: Bearer error="invalid_token"`; a request without a token, `401` with `WWW-Authenticate: Bearer` and no error. A request that used the `DPoP` scheme is answered with a `DPoP` challenge instead, naming the algorithms Hodor checks, `DPoP error="invalid_token", algs="ES256 PS256 RS256"`, or `error="invalid_dpop_proof"` when its proof was refused. A token without `openid` is answered `403` with `error="insufficient_scope"`. The answer names no reason; Hodor's logs do.

The answer is JSON with `sub`, the token's own, which is the `sub` of the ID token issued with it, and the claims of the token's scopes:

| Scope | Claims |
|---|---|
| `openid` | `sub`, as in the token |
| `profile` | `name`, the person's display name; `preferred_username`, their primary username; `given_name`, `family_name`, `middle_name`, `nickname`, `profile`, `picture`, `website`, `gender`, `birthdate` and `zoneinfo`, their [standard claims](identity.md#standard-claims); `locale`; `updated_at`, when the person last changed, in seconds. Each is left out when the person has none |
| `email` | `email`, the person's primary email address, and `email_verified`. Left out when they have no address |
| `address` | `address`, a JSON object of the parts the person has: `formatted`, `street_address`, `locality`, `region`, `postal_code`, `country`. Left out when they have no address |
| `phone` | `phone_number`, in E.164, and `phone_number_verified`. Left out when they have no number |
| `groups` | `groups`, the identifiers of the person's [effective groups](#the-groups-claim), all of them. An empty list when they are in none |

The claims the grant of the token was asked for UserInfo through [the `claims` parameter](#the-claims-parameter), when a consented scope covers them, are added to these, under the same names and with the same values, whatever the scopes of the token. The [claim mappers](#claim-mappers) of the token's client that name UserInfo add their claims after these.

The answer carries `Cache-Control: no-store`, and every answer, a refusal too, carries `x-fapi-interaction-id`, as a protected resource of FAPI does (Issue-153, [FAPI 1.0, Part 1, section 6.2.1, clause 11](https://openid.net/specs/openid-financial-api-part-1-1_0.html#protected-resources-provisions)): the client's own `x-fapi-interaction-id` when it sent one, and one only, that is a UUID in its usual form of 36 characters, written back in lower case; otherwise the request's own identifier, the one of `x-request-id`. Nothing else a client sends under that name is written back. The [Authorization API](authorization.md#who-may-ask) answers it the same way. A browser on another origin cannot call UserInfo yet: clients have no registered origins, so no cross-origin headers are sent. A browser on an origin a client of the tenant registered may call UserInfo and read its answer, as [calls from a browser on another origin](#calls-from-a-browser-on-another-origin) says.

### Signed UserInfo answers

Issue-130. A client whose administrator chose a UserInfo algorithm, its `userinfo_signed_response_alg`, gets its answers as a JSON Web Token signed by the tenant ([section 5.3.2](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse)); every other client gets JSON, as before. The client is the one the access token was issued to, read in the token's tenant once the token passed every check above: an answer is never signed for a client of another tenant, nor with another tenant's key.

| Part | Value |
|---|---|
| `Content-Type` | `application/jwt` |
| Header | `alg` the client's UserInfo algorithm, `kid` the key version that signed. No `typ`: the answer is not an ID token, and the [end-session endpoint](#logout-initiated-by-the-relying-party) refuses as a hint anything that does not say `typ` `JWT` |
| Claims | Those of the JSON answer, with the claims of the client's mappers, and then `iss`, the tenant's issuer, and `aud`, the client's identifier, as section 5.3.2 asks. A mapper can write neither: both are [names a mapper may not use](#names-a-mapper-may-not-use) |
| Signature | The tenant's active key of the algorithm, made at once if the tenant has none, as for [an ID token](#the-id-token). The same four algorithms are offered, and the same names are refused when the client is saved, with `oauth.client_userinfo_algorithm_invalid` |

The answer has neither `exp` nor `iat`, which section 5.3.2 does not ask for: a relying party reads it once, as it read the JSON answer, and a library that checks an ID token refuses it for lacking them, so it is never taken for one. `none` is not offered: an unsigned answer is the JSON one. The refusals of a token are the same as for a JSON answer, `401` and `403` with `WWW-Authenticate`, never a signed error: every check above comes first, a [certificate-bound token](#certificate-bound-access-tokens) presented without its certificate among them, and only a token that passes them all is answered, signed or not. When the key provider cannot sign, OpenBao unreachable for example, the answer is `500` and no unsigned answer is given instead.

A client checks the answer with [the tenant's published key set](keys.md#the-published-key-set), as it checks the ID token. A client that chose `userinfo_encrypted_response_alg` gets the answer, signed or not, encrypted to a key of its own ([encrypted answers](#encrypted-answers)).

### The `groups` claim

Issue-89. The scope `groups` asks for the [groups](identity.md#groups) the person is in. It is a scope of Hodor's, beside those of OpenID Connect: no resource server may define it, a client asks for it only if it may ask for it, as for any scope, and the consent page names it. Client credentials refuse it with `invalid_scope`, since nobody signed in.

- **Which groups.** The person's effective groups: those they are in directly and those that hold one of them, however deep. A resource server that gives something to a parent group need not know its children.
- **By identifier.** Each group is named by its `GroupId`, sorted, never by its name: a name can change, and a token issued before would then name another group, or none.
- **When.** The groups are read each time an access token is issued, the refreshed ones included. A person taken out of a group loses it from the next token.
- **Where.** In the access token and at UserInfo, not in the ID token: like the person's other claims, they stay out of a token that a browser may hold ([the ID token](#the-id-token)).
- **How many.** The access token carries at most 100. A person in more gets an access token without `groups`, so that a token never grows without bound, and UserInfo answers them all. A resource server that must decide for such a person asks the [Authorization API](../../api/api-spec.md), which reads every group.

### The `claims` parameter

Issue-124. A client asks for single claims of the person with `claims` ([OpenID Connect Core, section 5.5](https://openid.net/specs/openid-connect-core-1_0.html#ClaimsParameter)): a JSON object whose members `id_token` and `userinfo` each name the claims wanted there, each claim with `null` or an object of `essential`, `value` and `values`. The rules are [Decision 0047](../../decisions/0047-claims-and-the-person-s-claims.md), with the scopes that count as [Decision 0068](../../decisions/0068-claims-of-every-consented-scope.md) says.

**What it may ask for.** The person's claims, each covered by one scope:

| Scope | Claims |
|---|---|
| `profile` | `name`, `preferred_username`, `given_name`, `family_name`, `middle_name`, `nickname`, `profile`, `picture`, `website`, `gender`, `birthdate`, `zoneinfo`, `locale`, `updated_at` |
| `email` | `email`, `email_verified` |
| `address` | `address` |
| `phone` | `phone_number`, `phone_number_verified` |

A claim is given only when its scope is **consented to** for the client. For a client of a first-party application, that is a scope the client may ask for: its administrator decided for the person when the application was registered, as [consent](#consent) says. For a client of a third-party application, it is a scope of the request, every one of which the person agreed to before a code is issued, or a scope of the person's consent for the client that stands. A claim of any other scope is left out, as a voluntary claim Hodor does not give is: the person is not asked for it, and the consent page stays a page of scopes.

`sub`, `auth_time`, `acr`, `amr` and `sid` are in every ID token already, and `sub` in every answer of UserInfo; asking for them changes nothing but what the paragraphs on `acr` and `sub` below say. Any other name, `groups` and a name with a language tag such as `name#fr` among them, is ignored. Nothing in `claims` is used for a request without the scope `openid`.

**Where.** A claim asked under `id_token` is added to the ID token of the code; one asked under `userinfo` to the answer of UserInfo for every access token of the grant, beside the claims of its scopes; one asked under both, to both. Which claims are given is decided when the code is issued, from the consent at that moment, and kept with the grant. Each is the person's value when the token is issued or UserInfo answers, as UserInfo writes it, and is left out when the person has none.

**Essential claims.** A claim asked as essential that Hodor cannot give is left out, and the request goes on: OpenID Connect says a provider does not fail it, and the client decides what to do. The `value` and `values` of a claim are not checked against what the person has, but for two claims:

- **`acr`**, asked under `id_token` as essential, with `values` or `value`, is read as `acr_values` is: the weakest of the tenant's levels named must be reached, by a [step-up](#assurance-and-step-up) if needed, or the answer is `unmet_authentication_requirements`. Asked without `essential`, it is a preference: the person is not stepped up for it, and the ID token says what the session reached, as it always does. Each value is a text of printable characters without a space. An `acr` with a value or values and `acr_values` in one request is `invalid_request`.
- **`sub`**, asked with a `value` under either member, names the person the client expects. A session of someone else is not used: with `prompt=none` the answer is `login_required`, and otherwise the person signs in again. When the person who signs in is still not the one named, the answer is `access_denied`, so that a token never names someone the client did not expect. For a [pairwise client](#pairwise-subject-identifiers) the value is the pairwise identifier. A `sub` asked with two different values is `invalid_request`.

**The bound of the ID token.** The claims asked for the ID token share the bound of 4096 bytes that the [claim mappers](#the-bound-on-a-token) of the client have there. The mappers' claims count first, as they are written. Then each claim asked, in the order of the table above, costs its name and its value as JSON writes them, the two quotes, the colon and the comma. A claim that would cross the bound is left out whole, never cut, and those after it that still fit are added. The answer of UserInfo has no such bound.

**The bounds of the parameter.** `claims` holds at most 4096 bytes and names at most 64 claims across its two members, counted before unknown names are ignored. A member other than `id_token` and `userinfo` is ignored. A `claims` that is not a JSON object, a member `id_token` or `userinfo` that is not an object, a claim that is neither `null` nor an object, an `essential` that is not `true` or `false`, or `values` that is not a list, is `invalid_request`.

**`claims_locales`.** The languages the client prefers for the claims, separated by spaces, at most 255 characters, kept with the request. Hodor keeps each claim of a person in one language, so each claim is answered in it, without a language tag, whatever `claims_locales` asks: what OpenID Connect recommends of a provider that has claims in one language only ([section 5.2](https://openid.net/specs/openid-connect-core-1_0.html#ClaimsLanguagesAndScripts)).

### What a request may ask of the sign-in

The authorization endpoint already checks and keeps these parameters ([checking the request](#checking-the-request)). What each one does:

| Parameter | What happens |
|---|---|
| `prompt=none` | No page is shown. Without a session that is enough, the answer is `login_required` at the redirect address |
| `prompt=login`, `prompt=select_account` | The person signs in again, even with a session |
| `prompt=consent` | The person is asked for [consent](#consent), even for a first-party application and with a consent that stands |
| `prompt=create` | The person is sent to [register](#registering-for-an-application), in a tenant open to registration; elsewhere the answer is `invalid_request` |
| `max_age` | Only the methods proven within this many seconds count. A session with none, or whose recent methods are not enough, is [stepped up](#assurance-and-step-up), and `auth_time` in the tokens says when the person last proved something. Without it, the client's default max age, if it has one |
| `acr_values` | The weakest of the tenant's levels named here is what the person must reach; the session is [stepped up](#assurance-and-step-up) to it, or the answer is `unmet_authentication_requirements`. Without it, the client's default assurance levels, if it has any |
| `id_token_hint` | The browser's session answers the request only when its person is the one the hint names. Otherwise the person signs in again, or with `prompt=none` the answer is `login_required`; a person who then signs in as someone else gets `login_required` too |
| `display` | `page`, `popup` or `touch`. The pages are one layout that fits a whole window, a small one opened for them and a touch screen alike, so each value shows the same pages. `wap`, pages for telephones without a modern browser, is not offered |
| `login_hint` | The sign-in page starts with the identifier filled in. The person can change it; it is a hint, never a claim. When the tenant [routes by domain](federation.md#how-the-sign-in-page-follows-the-route), the page asks for the route of the address at once |
| `domain_hint` | Not of OpenID Connect: the domain of the person's organization, as Microsoft's identity platform reads it. The sign-in page asks for the [route](federation.md#how-the-sign-in-page-follows-the-route) of that domain at once, and goes to the organization's provider when a rule sends the domain to one provider alone. A hint, never a claim: the route is what the tenant's rules say of the domain |
| `ui_locales` | The pages use the first of these languages they have, before the browser's own |
| `claims` | Asks for the person's claims one by one, in the ID token, at UserInfo or both; an essential `acr` is a level to reach, and a `sub` with a value names the person expected ([the `claims` parameter](#the-claims-parameter)) |
| `claims_locales` | Kept. Every claim of a person has one language, which answers whatever is asked ([the `claims` parameter](#the-claims-parameter)) |

`login_hint`, `domain_hint` and `ui_locales` reach the pages in the address of the sign-in page, as `login_hint`, `domain_hint` and `ui_locales`.

### Discovery

The tenant describes itself at two addresses, with the same document, under each of its addresses: `/tenants/{slug}` on the installation's, and nothing on its [host](tenant.md#a-tenants-host), where the document names the host's issuer and the host's endpoints:

- `/tenants/{slug}/.well-known/openid-configuration`, where [OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html) looks for it, the issuer followed by the well-known path;
- `/tenants/{slug}/.well-known/oauth-authorization-server`, for OAuth clients that look for [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) metadata after the issuer the same way.

It names only what is built:

| Member | Value |
|---|---|
| `issuer` | The tenant's issuer, exactly as every token and redirect carries it |
| `registration_endpoint` | `{issuer}/oauth2/register`, only while [client registration](#client-registration) is on in the tenant. Left out otherwise, and the address answers `404` |
| `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `jwks_uri`, `revocation_endpoint`, `introspection_endpoint`, `end_session_endpoint`, `pushed_authorization_request_endpoint` | The eight addresses under `{issuer}/oauth2`; the seventh is [logout](#logout-initiated-by-the-relying-party), the last the [pushed request endpoint](#pushed-authorization-requests) |
| `response_types_supported` | `code`, `id_token`, `code id_token`, `none`, `token`, `id_token token`, `code token`, `code id_token token`: the [response types](#response-types-and-modes) a client may register, the last four only a [marked client](#the-mark-for-access-tokens-through-the-browser) |
| `response_modes_supported` | `query`, `fragment`, `form_post`, `query.jwt`, `fragment.jwt`, `form_post.jwt`, `jwt`: the [response modes](#response-modes) the authorization endpoint answers in |
| `grant_types_supported` | The grants the token endpoint answers: `authorization_code`, `refresh_token`, `client_credentials`, `urn:ietf:params:oauth:grant-type:token-exchange` and `urn:ietf:params:oauth:grant-type:device_code`, and `urn:ietf:params:oauth:grant-type:jwt-bearer` for [the JWT bearer grant](#the-jwt-bearer-grant), in every tenant; `urn:openid:params:grant-type:ciba` while the tenant offers [backchannel authentication](#whether-a-tenant-offers-it); and `implicit`, which OpenID Connect Discovery names for an ID token through the browser, answered by the authorization endpoint alone |
| `code_challenge_methods_supported` | `S256` |
| `dpop_signing_alg_values_supported` | `ES256`, `PS256` and `RS256`: the algorithms of a [DPoP](#dpop) proof Hodor checks (RFC 9449, section 5.1) |
| `token_endpoint_auth_methods_supported` | `client_secret_basic`, `client_secret_post`, `private_key_jwt`, `spiffe_jwt`, `none`; and, when the operator names [the header of a forwarded identity](../../api/api-spec.md#the-callers-identity-from-a-proxy), `tls_client_auth`, `self_signed_tls_client_auth` and `spiffe_x509` for `client-cert` and `x-forwarded-client-cert`, or `linkerd_identity` for `l5d-client-id` |
| `token_endpoint_auth_signing_alg_values_supported` | `ES256`, `RS256`, `PS256` |
| `revocation_endpoint_auth_methods_supported` | Those of the token endpoint: a public client may revoke its own tokens |
| `introspection_endpoint_auth_methods_supported` | Those of the token endpoint but `none`: a public client may not introspect |
| `revocation_endpoint_auth_signing_alg_values_supported`, `introspection_endpoint_auth_signing_alg_values_supported` | `ES256`, `RS256`, `PS256` |
| `id_token_signing_alg_values_supported` | `ES256`, `RS256`, `PS256`, `EdDSA` |
| `userinfo_signing_alg_values_supported` | `ES256`, `RS256`, `PS256`, `EdDSA`: the algorithms of [signed UserInfo answers](#signed-userinfo-answers). `none` is not named: a client that wants no signature gets JSON |
| `authorization_signing_alg_values_supported` | `ES256`, `RS256`, `PS256`, `EdDSA`: the algorithms of [signed answers](#signed-answers) (JARM, section 3). `none` is never one |
| `introspection_signing_alg_values_supported` | `ES256`, `RS256`, `PS256`, `EdDSA`: the algorithms of [signed introspection answers](#signed-introspection-answers) (RFC 9701, section 7). `none` is not named |
| `id_token_encryption_alg_values_supported`, `userinfo_encryption_alg_values_supported` | `RSA-OAEP`, `RSA-OAEP-256`, `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A256KW`: the algorithms of [encrypted answers](#encrypted-answers) |
| `id_token_encryption_enc_values_supported`, `userinfo_encryption_enc_values_supported`, `request_object_encryption_enc_values_supported` | `A128CBC-HS256`, `A256CBC-HS512`, `A128GCM`, `A256GCM` |
| `authorization_encryption_alg_values_supported`, `authorization_encryption_enc_values_supported` | As for ID tokens: the algorithms of [encrypted](#encrypted-answers) [signed answers](#signed-answers) (JARM, section 3) |
| `introspection_encryption_alg_values_supported`, `introspection_encryption_enc_values_supported` | As for ID tokens: the algorithms of [encrypted](#encrypted-answers) [signed introspection answers](#signed-introspection-answers) (RFC 9701, section 7) |
| `request_object_encryption_alg_values_supported` | `RSA-OAEP-256`, `ECDH-ES`: the algorithms of the tenant's [encryption keys](keys.md#encryption-keys), which [encrypted request objects](#encrypted-request-objects) are decrypted with |
| `subject_types_supported` | `public`, `pairwise` |
| `scopes_supported` | `openid`, `profile`, `email`, `address`, `phone`, `groups`. A tenant's own scopes belong to its resource servers and are not listed |
| `claims_supported` | The claims of the ID token and of UserInfo, `org_id`, `groups`, `c_hash` and `s_hash` among them. Claims of [claim mappers](#claim-mappers) are a client's, and are not listed |
| `acr_values_supported` | The names of the tenant's [assurance levels](tenant.md#assurance-levels), weakest first |
| `prompt_values_supported` | `none`, `login`, `consent`, `select_account`, and `create` when the tenant's [registration policy](tenant.md#registration-policy) is open ([registering for an application](#registering-for-an-application)). A tenant closed to registration leaves `create` out, as the specification lets a provider that does not support it do |
| `display_values_supported` | `page`, `popup`, `touch` |
| `ui_locales_supported` | `en`, `pt-BR` |
| `authorization_response_iss_parameter_supported` | `true` |
| `request_parameter_supported` | `true`: [request objects](#request-objects) by value are read |
| `request_object_signing_alg_values_supported` | `ES256`, `RS256`, `PS256` and `none`: `none` only for a client whose administrator chose it |
| `request_uri_parameter_supported` | `true`: [request objects at a client's address](#request-objects-at-a-clients-address) are fetched. Hodor's own references to pushed requests are named by `pushed_authorization_request_endpoint` and `require_pushed_authorization_requests` |
| `require_request_uri_registration` | `true`: only an address that starts with one the client registered is fetched |
| `claims_parameter_supported` | `true`: [the `claims` parameter](#the-claims-parameter) is read |
| `require_pushed_authorization_requests` | Whether the tenant [requires pushed requests](#requiring-pushed-requests) of every client: `false` unless it does. A client's own requirement, or that of its profile, never changes it, so a tenant whose clients of [FAPI 1.0 Advanced](#fapi-10-advanced) send requests by value says `false` |
| `backchannel_logout_supported`, `backchannel_logout_session_supported` | `true`: [back-channel logout](#back-channel-logout) is offered, and every logout token carries `sid` |
| `frontchannel_logout_supported`, `frontchannel_logout_session_supported` | `true`: [front-channel logout](#front-channel-logout) is offered, and the address of every frame carries `iss` and `sid` |
| `check_session_iframe` | `{issuer}/oauth2/check-session`, only while the tenant turns [session management](#session-management) on. Left out otherwise, and the address answers `404` |
| `backchannel_authentication_endpoint` | `{issuer}/oauth2/bc-authorize`, only while the tenant offers [backchannel authentication](#client-initiated-backchannel-authentication). Left out otherwise, with the three members below, and the address answers `404` |
| `backchannel_token_delivery_modes_supported` | `poll`, `ping` and `push` |
| `backchannel_authentication_request_signing_alg_values_supported` | `ES256`, `RS256`, `PS256`: the algorithms of a [signed request](#signed-requests) |
| `backchannel_user_code_parameter_supported` | `false`: Hodor offers no user code |
| `authorization_details_types_supported` | Every [type of authorization details](#types-of-authorization-details) of the tenant, ordered by type; left out when it has none (RFC 9396, section 10; Issue-197) |
| `device_authorization_endpoint` | `{issuer}/oauth2/device-authorization`: the [device authorization endpoint](#the-device-authorization-endpoint) (RFC 8628, section 4), named in every tenant, since the grant is a client's |
| `tls_client_certificate_bound_access_tokens` | `true` when the operator names a header that forwards certificates, `client-cert` or `x-forwarded-client-cert`: [certificate-bound access tokens](#certificate-bound-access-tokens) are offered (RFC 8705, section 3.3). Left out otherwise |
| `mtls_endpoint_aliases` | When the operator gives [the endpoints for mutual TLS](#the-endpoints-for-mutual-tls) a second address: `token_endpoint`, `pushed_authorization_request_endpoint`, `revocation_endpoint`, `introspection_endpoint`, `userinfo_endpoint`, `device_authorization_endpoint` and, when it is named, `backchannel_authentication_endpoint` at that address (RFC 8705, section 5). Left out otherwise |

**`spiffe_jwt` follows draft-ietf-oauth-spiffe-client-auth-03**, the version of the Internet-Draft Hodor implements ([checking a JWT-SVID](#checking-a-jwt-svid)). The draft is not yet a standard and may change; a change of the version Hodor follows is a change to Hodor, written in the changelog ([Decision 0029](../../decisions/0029-hodor-in-a-service-mesh.md#consequences)). `spiffe_x509` follows the same version, section 3.3 ([an identity forwarded by a proxy](#an-identity-forwarded-by-a-proxy)); the draft's `spiffe_wit` is not offered.

The document may be kept by caches for five minutes and carries `Access-Control-Allow-Origin: *`, as the key set does: it is public. It names the tenant's own assurance levels, through `create` its own registration policy, through `registration_endpoint` whether clients may register themselves, through `check_session_iframe` whether session management is on, and through `backchannel_authentication_endpoint` whether it offers backchannel authentication, so a change of any of them may take five minutes to reach a client that keeps it.

### Ports

| Port | Purpose |
|---|---|
| `KeyService` | Lists the tenant's published keys, to check an access token at UserInfo; signs a [signed UserInfo answer](#signed-userinfo-answers) |
| `JsonWebEncryption` | Encrypts an ID token or a UserInfo answer to the client's key ([encrypted answers](#encrypted-answers)), and reads an [encrypted request object](#encrypted-request-objects) for `KeyService` to decrypt, from the kernel |
| `Digest` | The SHA-256 of a forwarded certificate, compared with a bound token's `cnf` at UserInfo, from the kernel |
| `ClientStore` | Reads the token's client, for its UserInfo algorithm |
| `UnitOfWork` | The transaction the client is read in |
| `SignatureVerifier` | Checks the access token's signature, from the kernel |
| `IdentityService` | Reads the person, for UserInfo, from the identity context |
| `PersonClaimSources` | Reads the person's claims at the token endpoint, for those a client asks for the ID token through [the `claims` parameter](#the-claims-parameter), as for the [claim mappers](#claim-mappers) |
| `PersonMemberships` | The person's effective groups, for the `groups` claim |

## Logout initiated by the relying party

Issue-60. An application that signed a person in through Hodor can send their browser to Hodor to sign out there too ([OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)). The **end-session endpoint** is at `/tenants/{slug}/oauth2/logout`, advertised in [discovery](#discovery) as `end_session_endpoint`. It answers `GET` with the parameters in the query and `POST` with them in a form.

### The parameters

| Parameter | Meaning |
|---|---|
| `id_token_hint` | An ID token Hodor issued to the application, as it was signed or [encrypted to the tenant](#an-encrypted-id_token_hint). It says who the application believes is signed in, with which session (`sid`), and for which client (`aud`) |
| `client_id` | The client, for an application that has no ID token at hand |
| `post_logout_redirect_uri` | Where to send the person back to afterwards. It must be one of the client's [post-logout redirect addresses](#redirect-addresses), character for character |
| `state` | Given back with the person at that address, as it came |
| `ui_locales` | The languages the question to the person is asked in, as at the authorization endpoint |

`logout_hint` and parameters the endpoint does not know are ignored.

### An encrypted `id_token_hint`

Issue-152. An application whose ID tokens come [encrypted](#encrypted-answers) holds the signed ID token once it has decrypted one. To send it back as a hint without showing it to the browser, it may encrypt it again to one of the tenant's [encryption keys](keys.md#encryption-keys), as [OpenID Connect Core, section 3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest), and OpenID Connect RP-Initiated Logout allow ([Decision 0102](../../decisions/0102-finishing-dpop-security-profiles-and-encryption.md#an-id_token_hint-may-be-encrypted-to-the-tenant)). Every endpoint that reads a hint reads such a one: this endpoint, [the authorization endpoint](#checking-the-request), in the clear, inside a request object or pushed, and [the backchannel authentication endpoint](#the-person-the-hint-names).

- **A hint of five parts is an encrypted one**, of at most 32 kibibytes. It is decrypted first, with [the tenant's keys](keys.md#decrypting-what-is-sent-to-a-tenant), as an [encrypted request object](#encrypted-request-objects) is: `RSA-OAEP-256` with the tenant's RSA key or `ECDH-ES` with its elliptic curve key, and any of the four content encryptions.
- **What it holds is the hint.** It must be a signed ID token of three parts, at most 16 kibibytes as any hint, and is checked exactly as a hint sent signed alone. The encryption's `cty` is not read.
- **One refusal for every failure.** A hint that does not decrypt, whatever the reason, or that holds anything else, is refused as a hint that does not read, with the same code at each endpoint: nothing in the answer, nor in the steps taken, tells a failure of the encryption from a failure of the token ([JSON Web Encryption](keys.md#json-web-encryption)).
- **A client registers nothing for it.** Any client may send its hint signed or encrypted, whatever its own encryption settings.

### Checking the request

The request is checked before anything happens. A request that fails is answered with Hodor's own page, status `400`, that names the reason by its code, and **the browser is never sent to the address the request names**: until the request has been checked, that address could be anyone's.

| Failure | Code |
|---|---|
| A parameter is given more than once; `state` is longer than 1024 characters or holds characters outside printable ASCII; `ui_locales` is longer than 255 characters | `oauth.logout_request_invalid` |
| `id_token_hint` is not an ID token of this tenant: of five parts, one that does not [decrypt](#an-encrypted-id_token_hint) with the tenant's keys or holds anything else; not three parts, a header that is not `typ` `JWT` and `alg` one of the four a client's ID tokens may be signed with, `ES256`, `RS256`, `PS256` and `EdDSA`, a `kid` the tenant does not publish, a signature that does not verify, or an `iss` that is not the tenant's issuer | `oauth.logout_id_token_hint_invalid` |
| `client_id` is not a client of this tenant, or the client or its application is disabled; or `post_logout_redirect_uri` is given and the request names no client, by `client_id` or by the hint's `aud` | `oauth.logout_client_unknown` |
| `client_id` and the hint's `aud` name different clients | `oauth.logout_client_mismatch` |
| `post_logout_redirect_uri` is not one of the client's post-logout redirect addresses | `oauth.logout_redirect_uri_unregistered` |

**The hint's `exp` is not checked.** The specification allows an expired ID token here: it is a hint of who is signed in, not a credential, and an ID token lives five minutes while a session lives hours. Its signature is checked, so that its `aud` can be trusted for the return address and its `sid` for skipping the question below.

### What happens

| The browser… | What happens |
|---|---|
| has no valid session of the tenant | There is nothing to end; the request [finishes](#finishing) |
| sent a `GET` with a valid session, and an `id_token_hint` whose `sub` is that person and whose `sid` is that session, as the hint's client knows them: the user and session identifiers, or for a [pairwise client](#where-a-pairwise-identifier-comes-back) their pairwise identifiers | The session ends at once and the request finishes |
| anything else: no hint, a hint for another session or another person, or a `POST` | The person is [asked](#asking-the-person) |

A `POST` always asks. A form that another site posts does not carry the session cookie (it is `SameSite=Lax`), so Hodor cannot see from such a request which session the browser holds; the question is asked from Hodor's own pages, which can.

The person is asked whenever the request does not prove that it comes from the session it ends, as the specification requires: otherwise any site could sign a person out of Hodor by sending their browser to this address.

**Ending the session** is what signing out does ([the interaction interface](../../api/interaction-api.md#routes-for-a-signed-in-person)): the session is revoked, with the reason `relying_party_logout` in its event and so in the audit log, and the browser is told to forget the session cookie. With it ends every refresh token family made in that session without `offline_access` (Issue-57). Access tokens already issued live out their few minutes; revoking them is Issue-58. Grants are not revoked: access the person gave with `offline_access` goes on. Every client the person signed in to with the session, the one that asked included, is then told through [back-channel logout](#back-channel-logout) if it has an address for it, and through [front-channel logout](#front-channel-logout) if it has an address for that. The browser is told to forget its [browser state](#the-browser-state) too, so that the `check_session_iframe` of every client answers `changed`.

**When the session ends at once** and a client of the session has a front-channel logout address, the browser is not sent back yet: the return address and `state` are kept in the cookie `__Secure-hodor_logout`, as when the person is [asked](#asking-the-person), and the browser is sent to the [signed-out page](#the-signed-out-page), `/tenants/{slug}/account/signed-out?continue=logout`, with `ui_locales` when the request had it. The page loads the frames and then goes on to the [finish](#finishing). When no client has such an address, the request finishes at once, as before.

### Asking the person

1. The checked request is kept in the cookie `__Secure-hodor_logout`: the client, the return address and `state`. It holds nothing secret; it only says where to go afterwards, and it is checked again when it is used. It is `HttpOnly`, `Secure`, `SameSite=Strict`, with `Path=/tenants/{slug}` and a `Max-Age` of 600 seconds.
2. The browser is sent to the hosted pages, `/tenants/{slug}/account/sign-out`, with `ui_locales` when the request had it.
3. The page asks who is signed in. When nobody is, it goes on to the [finish](#finishing) at once. Otherwise it asks "Sign out of {tenant}?", with two buttons:
   - **Sign out** ends the session through the interaction interface, as the account page does, and goes on to the finish: through the [signed-out page](#the-signed-out-page) with `continue=logout`, which loads the frames of [front-channel logout](#front-channel-logout), when the server kept some for the sign-out, and straight there otherwise.
   - **Stay signed in** goes to the account page. The application is not told: the person stays signed in to Hodor and can sign in to the application again.

### Finishing

`GET /tenants/{slug}/oauth2/logout/finish` is where a request that was asked about ends, and one that ended the session at once while clients were told through the browser; any other request ends the same way without it.

- The cookie is read and removed. Its client must still be a client of the tenant, enabled, and its return address still one of the client's post-logout redirect addresses; otherwise the return address is dropped.
- When the browser still has a valid session, the person chose to stay or came here some other way: the browser is sent to the account page.
- Otherwise, with a return address, the browser is sent there, with `state` when the request had one. Without one, it is sent to the sign-in page, which says the person is signed out.

Every answer of the end-session endpoint carries `Cache-Control: no-store`.

### Ports

| Port | Purpose |
|---|---|
| `KeyService` | Lists the tenant's published keys, to check the `id_token_hint`, and decrypts a hint encrypted to the tenant |
| `JsonWebEncryption` (kernel) | Reads an encrypted hint, for `KeyService` to decrypt; given with `with_encrypted_hints`. Without it, an encrypted hint is refused as one that does not read |
| `SignatureVerifier` | Checks the hint's signature, from the kernel |
| `ClientStore` | Loads the client, to check the return address |

The session is looked up and ended by the HTTP layer through the session context, as the authorization endpoint looks it up.

## Back-channel logout

Issue-100. When a person's session at Hodor ends, every application they signed in to with it is told, server to server: Hodor's worker sends each of their clients a **logout token** at the client's [back-channel logout address](#the-back-channel-logout-address) ([OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)). The application then ends its own session for that person. Nothing passes through the person's browser, so a browser that was closed, or an application in another tab, is told all the same. Why it is built this way is [Decision 0037](../../decisions/0037-back-channel-logout.md).

![Back-channel logout, message by message, between the person's browser, hodor-server, the outbox, hodor-worker, the table oauth.logout_delivery and each client's address: the browser signs out, or logout is initiated by the relying party; hodor-server writes session.revoked to the outbox in the transaction that ends the session; hodor-worker takes the next event and writes one delivery per client signed in to with the session, in the same transaction that marks the event dispatched; hodor-worker leases a delivery that is due, signs a logout token with the tenant's key and posts it to the client's back-channel logout address through the guarded outbound client; in the group "The client answers 2xx", the delivery is marked delivered; in the group "Any other answer, no answer, or an address that may not be called", it is tried again after a longer wait, or set aside after the last attempt](../../images/diagrams/oauth-back-channel-logout.svg)

### Which sessions, which clients

**When.** Whenever a session is ended on purpose: its event `session.revoked` ([the session context](session.md)). That is the person signing out, or ending their other sessions, through [the interaction interface](../../api/interaction-api.md#routes-for-a-signed-in-person); [logout initiated by the relying party](#logout-initiated-by-the-relying-party); an administrator ending a session (`DELETE /sessions/{session_id}` of [the administration interface](../../api/admin-api.md)); a password reset, which ends every session of the person; and a SCIM directory [deprovisioning](provisioning.md) the person. And for one client, when the person [signs that application out](#signing-an-application-out-of-a-session) of the session: its event `oauth.application_signed_out`. A session that runs out by itself, idle or at its absolute end, has no event and sends nothing; nor does one that ends because its person was suspended, which happens at its next request.

**Which clients.** Every client that was issued a code in that session for a request with the scope `openid`, that is, every client with a [grant](#the-authorization-code) made in the session with `openid` among its scopes, whatever the grant's status since. Of those, the ones that, when the session ends:

- have a back-channel logout address;
- are enabled, and so is their application.

A client gets **one** logout token for a session, however many codes it got in it. A client that only used client credentials, or a request without `openid`, signed nobody in and gets none.

**Rules:**

- **A tenant's sessions only ever reach its own clients.** The handler runs in the session's tenant and reads that tenant's grants and clients only, under row-level security.
- **Deliveries are made once per event.** The outbox hands `session.revoked` and `oauth.application_signed_out` to the OAuth context's handler, beside the audit log and the fan-out of webhooks; it writes one delivery per client inside the dispatcher's transaction, unique per event and client, so an event handled again makes none twice. A client signed out of a session and signed in again in it is told again when the session ends; one signed out that never came back gets a second logout token for the same `sid` then, which it handles as a repeated one ([Decision 0119](../../decisions/0119-the-account-pages-completed.md)).
- **The address is the client's at the time of each attempt.** A client whose address was changed is sent to the new one; one that lost its address or was disabled before the attempt gets nothing, and its delivery is [set aside](#deliveries-and-retries) at once.

### The logout token

A JSON Web Token signed by the [keys context](keys.md) with the tenant's active key of the client's [ID token algorithm](#the-id-token), so that the client checks it with the key set it already reads for its ID tokens ([Back-Channel Logout, section 2.4](https://openid.net/specs/openid-connect-backchannel-1_0.html#LogoutToken)).

| Part | Value |
|---|---|
| Header | `alg` the client's ID token algorithm, `typ` `logout+jwt`, `kid` the key version that signed |
| `iss` | The tenant's issuer, as in the ID token |
| `sub` | The person, as in the ID token: their user identifier, or for a [pairwise client](#pairwise-subject-identifiers) the pairwise identifier of its sector, computed at each attempt |
| `aud` | The client's identifier, alone |
| `iat` | When it was signed |
| `exp` | Two minutes after `iat` |
| `jti` | 16 random bytes in base64url, new for every token |
| `events` | `{"http://schemas.openid.net/event/backchannel-logout": {}}`, which says that this is a logout token and nothing else |
| `sid` | The session that ended, as in the ID tokens issued in it: its identifier, or for a pairwise client its pairwise identifier |

There is no `nonce`: the specification forbids it, so that a logout token cannot pass for an ID token. Both `sub` and `sid` are always there, so a client that asked for `sid` with [back-channel logout session required](#clients) has it, and one that tracks people by `sub` has that.

**Each attempt is signed anew**, with its own `iat`, `exp` and `jti`. A logout token lives two minutes, and the attempts of a delivery last up to an hour: a token signed once would have expired by the third attempt, and a client that remembers the `jti` it saw, as the specification suggests, would refuse a token it had seen before but not acted upon. A client that receives two tokens for one session, which can happen (see [at least once](#deliveries-and-retries)), ends the session at the first and finds nothing to end at the second.

What a client does with it is the specification's section 2.6: it checks the signature against the tenant's key set (`jwks_uri`), the `iss`, the `aud`, the `iat`, the `typ` or the `events`, that there is no `nonce`, and, if it keeps them, that the `jti` is new; then it ends its session for `sid`, or every session of `sub`.

### How it is sent

| Part of the request | Value |
|---|---|
| Method and address | `POST` to the client's back-channel logout address |
| `content-type` | `application/x-www-form-urlencoded` |
| Body | `logout_token=` and the token, and nothing else |

- **No cookie and no redirect.** A redirect is not followed, since a public address could send Hodor to a private one; it is a failed attempt.
- **An attempt has 10 seconds**, from connecting to the end of the answer, and the answer may be at most 64 kibibytes; Hodor reads nothing of it but its status.
- **Delivered means a status from 200 to 299.** The specification asks for `200`, and allows that some frameworks answer `204`. Any other status is a failed attempt, `400` among them: the client refused the token, and a token signed anew may be taken.

### Deliveries and retries

| Field | Meaning |
|---|---|
| Identifier | A `LogoutDeliveryId` |
| Client | Where it goes; the address is read from the client at every attempt |
| Session, person | The session that ended, the `sid`, and whose it was, the `sub` |
| Status | `pending`, `delivered` or `set_aside` |
| Attempts | How many times sending was tried |
| Next attempt | When it is due |
| Leased until | While a worker is sending it, the moment its lease ends |
| Last response status | The status of the last answer, if there was one |
| Last error | Why the last attempt failed, for administrators |
| Created at, finished at | When it was made, and when it was delivered or set aside |

Sending follows the webhooks context, rule for rule ([leases, and one slow endpoint](webhooks.md#leases-and-one-slow-endpoint)):

- **Never inside a transaction.** A short transaction leases a due delivery after counting, under a lock of its client, how many of the client's deliveries are leased already; the token is signed and the request made with no transaction open; another short transaction records the result if the delivery is still as it was leased.
- **One slow client does not hold up the others.** A client never has more than 4 deliveries in flight, whichever worker sends them, and a worker sends up to 16 at once, each on its own. A lease lasts the time limit of an attempt and one minute more; a worker that stops in the middle of one loses nothing.
- **Waits grow.** After the first failed attempt the next waits 30 seconds, and each wait is twice the one before, up to one hour.
- **A delivery is set aside after its eighth failed attempt**, with the event `oauth.backchannel_logout_set_aside`, and stays so until the cleanup removes it. A delivery whose client no longer has an address, or is disabled, is set aside at once, with that reason, without a request.
- **At least once, not in order.** If a worker stops after the client took a token and before that was recorded, the delivery is sent again when its lease ends, with a new token.
- **Without `HODOR_SECRET_KEYS` or `HODOR_PUBLIC_URL`**, a worker sends nothing: it cannot sign, or cannot name the issuer. Deliveries are still made, and wait.

The issuer of a token is `{HODOR_PUBLIC_URL}/tenants/{slug}`, as the server names it: the worker is given the same public address as the server, and reads the tenant's slug through the tenant context. A delivery made for a session on the tenant's [host](tenant.md#a-tenants-host) records the host, and its token's issuer is `https://{host}`.

### Bounds

| What | Bound |
|---|---|
| A client's back-channel logout address | 1, at most 2000 characters |
| Logout tokens for one client and one session | 1 delivery, sent again only if an attempt fails or a lease runs out |
| A logout token's life | 2 minutes |
| Attempts of a delivery | 8, from 1 to 20 with `HODOR_BACKCHANNEL_LOGOUT_MAX_ATTEMPTS` |
| Waits between attempts | From 30 seconds, doubling, up to 1 hour |
| The time an attempt may take | 10 seconds, from 1 to 30 with `HODOR_BACKCHANNEL_LOGOUT_TIME_LIMIT_SECONDS` |
| The answer of a client | 64 kibibytes, of which only the status is read |
| Redirects | None followed |
| Deliveries in flight to one client | 4 |
| Deliveries in flight from one worker | 16 |
| How long a finished delivery is kept | 30 days after it was delivered or set aside, by [the cleanup](../../operations/deployment.md#cleanup) (`logout_deliveries`) |

### Events

| Event type | When | Fields |
|---|---|---|
| `oauth.backchannel_logout_set_aside` | A delivery failed for the last time, or its client could no longer be sent to | `delivery_id`, `client_id`, `session_id`, `attempts` |

It goes to the audit log. It carries no address and no token, and it is not in [the catalog of webhooks](webhooks.md#which-events-are-published).

### Ports

| Port | Purpose |
|---|---|
| `SessionClients` | The clients issued a code with `openid` in a session, from the tenant's grants |
| `LogoutDeliveryStore` | Store a tenant's deliveries, unique per event and client; hold a client while its leases are counted; take a delivery for a lease, skipping one another worker holds; count a client's leased deliveries; record what an attempt did |
| `DueLogoutDeliveries` | Find the deliveries that are due, across tenants. Not bound to a tenant; only the worker is given it |
| `TenantIssuer` | The issuer of a tenant at the address a delivery records, for the worker, which has no request to read it from: `{HODOR_PUBLIC_URL}/tenants/{slug}`, or `https://{host}` for a delivery made on the tenant's [host](tenant.md#a-tenants-host) |
| `ClientStore`, `ApplicationStore` | Whether a client has an address, and whether it and its application are enabled |
| `KeyService` | Signs the logout token with the tenant's key, making the first key of an algorithm when there is none, as the token endpoint does |
| `HttpClient` (kernel) | Sends the token; the guarded client |
| `DestinationCheck` (kernel) | Checks an address when it is set; the guarded client again |
| `RandomSource` (kernel) | The `jti` |

### Storage

`oauth.logout_delivery` is a tenant table under row-level security.

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `client_id` | `uuid` | References `oauth.client` with the tenant; removed with it |
| `session_id`, `user_id` | `uuid` | The session and the person. Not references: contexts do not reference each other's tables |
| `event_id` | `uuid` | The event that made the delivery, `session.revoked` or `oauth.application_signed_out`. Unique with the client (migration 0169); a delivery made before it took the delivery's own identifier |
| `status` | `text` | `pending`, `delivered`, `set_aside` |
| `attempts` | `integer` | |
| `next_attempt_at`, `leased_until` | `timestamptz` | |
| `last_response_status` | `integer` | |
| `last_error` | `text` | At most 500 characters |
| `created_at`, `finished_at` | `timestamptz` | `finished_at` is set exactly when the delivery is not pending |

A partial index on `next_attempt_at` of the pending deliveries serves the worker's search across tenants, through its platform connection; each delivery is then leased and recorded inside its tenant. `oauth.authorization_grant` gains an index by tenant and session, for finding a session's clients.

### Configuration

Settings of `hodor-worker`; see [local setup](../../development/local-setup.md#hodor-worker) for every setting of the worker.

| Setting | Default | Meaning |
|---|---|---|
| `HODOR_PUBLIC_URL` | — | The address people reach the installation at, as the server has it: the issuer of a logout token starts with it. Without it nothing is sent and deliveries wait |
| `HODOR_TENANT_HOST_PORT` | `443` | The port the operator's web server answers tenants' hosts at, as the server has it: written in the issuer of a delivery made on a host when it is not 443 |
| `HODOR_SECRET_KEYS` | — | The same root keys as the server's, to sign with the tenant's keys. Without them nothing is sent |
| `HODOR_BACKCHANNEL_LOGOUT_MAX_ATTEMPTS` | 8 | Attempts before a delivery is set aside, 1 to 20 |
| `HODOR_BACKCHANNEL_LOGOUT_FIRST_RETRY_MS` | 30000 | The wait after the first failed attempt, in milliseconds; each next wait is twice as long, up to one hour |
| `HODOR_BACKCHANNEL_LOGOUT_TIME_LIMIT_SECONDS` | 10 | The longest an attempt may take, 1 to 30 |
| `HODOR_BACKCHANNEL_LOGOUT_POLL_INTERVAL_MS` | 1000 | The pause when nothing is due |
| `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` | — | The development exception of the guarded client, as for the server and for webhooks. Never set anywhere real |

### Metrics

| Metric | Meaning |
|---|---|
| `hodor.backchannel_logout.attempts` | Attempts, by `outcome`: `delivered`, `retrying`, `set_aside` or `skipped` |
| `hodor.backchannel_logout.passes` | Passes of the delivery loop, by `outcome`: `ok` or `error` |

## Front-channel logout

Issue-139. When a person's session at Hodor ends in their browser, every application they signed in to with it that registered a [front-channel logout address](#the-front-channel-logout-address) is told through that same browser: Hodor's signed-out page loads each address in an invisible frame, with `iss` and `sid`, and the application ends its own session for that person ([OpenID Connect Front-Channel Logout 1.0](https://openid.net/specs/openid-connect-frontchannel-1_0.html)). It reaches applications that have no server of their own to be told at, such as a single-page application. Why it is built this way is [Decision 0050](../../decisions/0050-logout-and-session-state-in-the-browser.md), with the choices of [Decision 0081](../../decisions/0081-the-frames-of-the-signed-out-page.md).

![Front-channel logout, message by message, between each client's front-channel logout address, the person's browser, hodor-server and the table oauth.frontchannel_logout: the browser signs out, or logout is initiated by the relying party; hodor-server ends the session and keeps the frames of the session's clients under the hash of a new handle; it answers with the handle in a cookie and sends the browser to the signed-out page; the browser asks for GET /account/signed-out with the handle and gets the page, its policy allowing the frames' sites only; it asks for GET /interaction/signed-out with the handle and gets the frames' addresses, read from the kept row; the browser loads each address in a hidden frame, with iss and sid; once every frame has loaded, or five seconds have passed, it goes on to the finish of the logout, or to the sign-in page](../../images/diagrams/oauth-front-channel-logout.svg)

### When, and which clients

**When.** A session ends in the browser that holds it: the person signs out, on the account page or on the [sign-out page](#asking-the-person), through `DELETE /interaction/session` of [the interaction interface](../../api/interaction-api.md#routes-for-a-signed-in-person), or ends that same session from the list of their sessions; or the end-session endpoint ends the session [at once](#what-happens) for a hint that proves it. And for one client, when the person [signs that application out](#signing-an-application-out-of-a-session) of the session the browser holds: one frame, for that client alone. A session ended any other way, by the person ending their other sessions, by an administrator, by a password reset or by a SCIM directory deprovisioning the person, has no page in its own browser to load frames in: its clients are told through [back-channel logout](#back-channel-logout) if they have an address for it, or not at all. The console says so beside the address.

**Which clients.** Those [back-channel logout](#which-sessions-which-clients) finds: every client with a grant made in the session with `openid` among its scopes, whatever the grant's status since. Of those, the ones that, when the session ends, have a front-channel logout address and are enabled, and so is their application. A client gets **one** frame, however many codes it got in the session. A client with both addresses is told both ways, and handles the second notice of one logout as it handles a repeated logout token.

**A tenant's sessions only ever frame its own clients.** The frames are made in the session's tenant, from that tenant's grants and clients only, under row-level security, and kept in that tenant.

### The address of a frame

The client's front-channel logout address, with two parameters added to its query, form encoded: after `&` when the address has a query, after `?` when it has none.

| Parameter | Value |
|---|---|
| `iss` | The tenant's issuer at the address the session is at, `{HODOR_PUBLIC_URL}/tenants/{slug}` or `https://{host}`, as in the client's ID tokens |
| `sid` | The session as that client knows it: the session's identifier, or for a [pairwise client](#pairwise-subject-identifiers) the pairwise identifier of the session, the `sid` of the client's ID tokens |

Both are always there, whether or not the client set front-channel logout session required. A frame never carries the `sid` another client knows the session by.

### Kept on the server

The frames are made by the server, once, when the session ends, and **never taken from the browser**:

1. The server makes a **handle** of 32 random bytes and keeps the frames' addresses in `oauth.frontchannel_logout`, under the SHA-256 of the handle, for 120 seconds.
2. The browser gets the handle, in base64url, in the cookie `__Secure-hodor_signed_out`: `HttpOnly`, `Secure`, `SameSite=Lax`, with `Path=/tenants/{slug}` and a `Max-Age` of 120 seconds. `Lax` and not `Strict`, because the signed-out page is reached by a redirect that a request from the application's site started, and the page needs the cookie to be sent with it.
3. The [signed-out page](#the-signed-out-page) and `GET /interaction/signed-out` read the row by the hash of the handle the cookie holds, in the tenant the address names. A handle that is unknown, expired, of another tenant or not a handle at all finds no row, and the page loads no frame.

A session that ends with no client to frame keeps no row, and its answer tells the browser to forget a cookie of an earlier sign-out. The row is not removed when it is read: the page may be loaded again during its life, which tells the clients again of a logout they already know of. [The cleanup](../../operations/deployment.md#cleanup) removes it once it has expired (`frontchannel_logouts`).

**If the frames cannot be made**, because storage fails, the session has ended all the same: the person is signed out, the failure is logged, and the page loads no frame. Back-channel logout does not depend on it.

### The signed-out page

`/tenants/{slug}/account/signed-out` is a page of [the hosted pages](../hosted-pages.md#the-pages).

- The browser comes to it only when there are frames to load: the end-session endpoint sends it there when it kept some, and the account page and the sign-out page ask `GET /interaction/signed-out` first and go on without it when the answer is empty.
- It asks `GET /interaction/signed-out` for its frames, and loads each address in a frame of its own. A frame is invisible, takes no clicks (`pointer-events: none`) and is sandboxed with `allow-scripts allow-same-origin` only: the client's page may run its script and reach its own cookies, but may not navigate Hodor's page, open a window or submit a form.
- It says, while it waits, that the person's applications are being told they signed out.
- It goes on when every frame has loaded or **five seconds** have passed, whichever comes first. A frame that never loads does not keep the person waiting longer.
- **Where it goes on to:** with `continue=logout` in its address, to the [finish](#finishing) of the end-session endpoint, which sends the person back to the application or to the sign-in page; without it, when the person signed out from the account page, to the sign-in page, which says the person is signed out. `continue` names one of these two places of Hodor's own, never an address.
- Without frames, or when its request fails, it goes on at once.

### The policy of the signed-out page

The page is sent with the [policy of the hosted pages](../hosted-pages.md#content-security-policy), with one directive more for that answer only: `frame-src`, naming the sites of the frames it loads, each once. A site is the address's scheme, host and port, such as `https://payroll.example.com` or `https://payroll.example.com:8443`. Without a frame, the page has no `frame-src`, and `default-src 'none'` forbids every frame.

The answer carries `Cache-Control: no-store`: it is made for one browser's sign-out. The policy names sites, not whole addresses: an address may be 2000 characters long and a session may have many clients, while a response header that grows that long is refused by some proxies; and a browser no longer compares the path once a frame is redirected. A site is the client's own, since it shares the site of one of the client's redirect addresses. The policy's `frame-ancestors 'none'` stays: Hodor's page is never framed itself.

### Bounds

| What | Bound |
|---|---|
| A client's front-channel logout address | 1, at most 2000 characters |
| Frames for one client and one sign-out | 1 |
| How long the page waits for its frames | 5 seconds |
| The life of the kept frames, and of the cookie that names them | 120 seconds |
| How long expired frames are kept | Until the next pass of [the cleanup](../../operations/deployment.md#cleanup) (`frontchannel_logouts`, retention 0) |

### Ports

| Port | Purpose |
|---|---|
| `SessionClients` | The clients issued a code with `openid` in a session, as for back-channel logout |
| `ClientStore`, `ApplicationStore` | Whether a client has a front-channel logout address, and whether it and its application are enabled |
| `FrontChannelLogoutStore` | Keep the frames of a sign-out under the hash of its handle; find them by that hash while they live |
| `PairwiseSubjects` | The pairwise `sid` of a pairwise client |
| `Digest` (kernel) | The SHA-256 of the handle |
| `RandomSource` (kernel) | The handle |
| `Clock` (kernel) | When the frames stop being readable |

The HTTP layer ends the session through the session context, then asks the OAuth context for the frames; the session context does not know it does.

### Storage

`oauth.frontchannel_logout` is a tenant table under row-level security (migration 0124).

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `handle_hash` | `bytea` | The SHA-256 of the handle; 32 bytes, unique in the tenant. The handle itself is never stored |
| `session_id` | `uuid` | The session that ended. Not a reference: contexts do not reference each other's tables |
| `frames` | `text[]` | The addresses of the frames, in the order they are loaded; at least one |
| `created_at`, `expires_at` | `timestamptz` | `expires_at` is 120 seconds after `created_at`, by a check constraint |

An index on `expires_at` serves the cleanup.

## Signing an application out of a session

Issue-176. A person signs one application out of one of their sessions on [the sessions page](../hosted-pages.md#a-persons-sessions), and the other applications of the session stay signed in ([Decision 0119](../../decisions/0119-the-account-pages-completed.md)).

### The applications of a session

The applications signed in with a session are the clients with an **active** [grant](#the-authorization-code) of the person made in that session whose scopes hold `openid`, each once. A client that used a request without `openid` signed nobody in, and is not listed. A grant revoked, for any reason, takes its client off the list until the client gets a new grant in the session. Each is named as [the list of consents](#what-the-page-shows) names it: its application's name, or a registered client's own `client_name`. `GET /interaction/sessions` of [the interaction interface](../../api/interaction-api.md#listing-sessions) answers them with each session.

### What signing out does

`DELETE /interaction/sessions/{session_id}/applications/{client_id}`, for a session of the person that is active:

1. Every active grant of the person for that client made in that session is revoked, with the reason `signed_out`, in one unit of work. A refresh of their families is refused from then on, and their access tokens are no longer in force: introspection answers them inactive and UserInfo refuses them ([the register of access tokens](#revocation-introspection-and-metadata)). A resource server that checks tokens on its own accepts one until it expires.
2. `oauth.application_signed_out` is recorded, with the client, the person and the session, and `oauth.grant_revoked` for each grant.
3. The client is told through [back-channel logout](#back-channel-logout): the worker's fan-out hears the event and makes one delivery for that client, with the logout token of that session, its `sub` and `sid` as for the session's end, when the client has a back-channel logout address and is enabled with its application.
4. When the session is the browser's own, the client is told through [front-channel logout](#front-channel-logout) too: the server keeps one frame for it, when it has a front-channel logout address and is enabled with its application, and the browser loads it on the signed-out page, which comes back to the sessions page.

| Rule | Why |
|---|---|
| Only the person's own active session, in the tenant of the address. One that is not theirs, has ended or does not exist is `404` `session.not_found`, all alike | A person never signs another's applications out, nor learns of their sessions |
| A client with no active `openid` grant of the person in that session is `404` `oauth.application_not_signed_in` | Nothing to sign out |
| The session and the other clients' grants are untouched | The acceptance: signing one application out leaves the others |
| The application may sign the person in again without asking, while the session lasts | Signing an application out ends what it holds, not the person's session at Hodor. Ending the session ends both |
| Another session's browser is not told through the front channel | It is not here to load a frame, as when another session is ended |

### Events

| Event type | When |
|---|---|
| `oauth.application_signed_out` | A person signed an application out of a session. It carries the client, the user and the session |

It goes to the audit log, with the person as its actor.

## Session management

Issue-140. An application whose page signed a person in through Hodor can watch, from that page, whether the person's session at Hodor is still the one it signed in with, without asking Hodor's server every time ([OpenID Connect Session Management 1.0](https://openid.net/specs/openid-connect-session-1_0.html)). Every authorization answer carries `session_state`. The application's page loads Hodor's `check_session_iframe` in a hidden frame and posts it, now and then, its client identifier and that `session_state`. The iframe answers `unchanged` while the browser's session is the one the value was made for, and `changed` once the person signed out, or signed in again. The application then asks again with `prompt=none`. Why it is built this way is [Decision 0050](../../decisions/0050-logout-and-session-state-in-the-browser.md), with the choices of [Decision 0088](../../decisions/0088-session-management-as-built.md).

![Session management, message by message, between the application's page, the check_session_iframe and hodor-server: the page sends the authorization request in the browser and gets the answer with session_state, and the browser state in a cookie; the page loads {issuer}/oauth2/check-session in a hidden frame and posts it the message "client_id session_state"; the iframe asks hodor-server, once, whether the caller's origin is one of the client's, and gets {"registered": true}; the iframe computes the SHA-256 of the client, the origin, the browser state and the salt, and posts back "unchanged" or "changed"](../../images/diagrams/oauth-session-management.svg)

**Off unless the tenant turns it on**, with its [session management policy](tenant.md#session-management-policy). While it is off, discovery leaves out `check_session_iframe`, both addresses of the iframe answer `404`, no answer carries `session_state`, and Hodor writes no browser state. The setting applies to every client of the tenant: the specification has no setting of a client for it.

**It fails in browsers that block cookies of other sites in frames**: the iframe then reads no browser state and answers `changed` every time, and the application asks again with `prompt=none` every time. An application that must be told a session ended is told through [back-channel logout](#back-channel-logout), which no browser can stop.

### The browser state

The browser state is a value of 32 random bytes the browser keeps in a cookie of its own, which says only which of its sessions at the tenant it is in. It is **not the session**: the session's token stays in its own cookie, `HttpOnly`, where no script reads it, and the browser state grants nothing.

| Attribute | Value | Why |
|---|---|---|
| Name | `__Secure-hodor_browser_state` | The prefix that Hodor's other cookies carry: a browser accepts the cookie only over HTTPS |
| Value | 32 random bytes in base64url, 43 characters | Anything else is read as no browser state |
| `Path` | `/tenants/{slug}` | One per tenant: the browser sends it only to the tenant's own addresses, the iframe among them |
| `Max-Age` | Up to the session's absolute end | The cookie never outlives the session it was made for |
| `SameSite` | `None` | The iframe reads it in a frame of another site |
| `Secure` | Always | |
| `HttpOnly` | Not set | The iframe's script reads it |

**Made at the authorization endpoint.** In a tenant that turns session management on, every answer of the endpoint, at `/authorize` and at `/authorize/resume`, looks at the browser's session, the one its session cookie names, valid now, and at its browser state:

| The browser has | The browser state of the answer | The cookie |
|---|---|---|
| A session of the tenant, and a browser state | That browser state | Left as it is |
| A session of the tenant, and no browser state | A new browser state | Set, with a `Max-Age` up to the session's absolute end |
| No session, and a browser state | None | Forgotten |
| No session, and no browser state | None | Not written |

A session that a request does not use, because its `id_token_hint` names another person, still counts: the browser is in it.

**Forgotten at every sign-in and every sign-out.** A completed sign-in, whether it makes a new session or steps one up, and every way a person ends a session in their browser, the sign-out of [the interaction interface](../../api/interaction-api.md#routes-for-a-signed-in-person), ending that same session from the list of their sessions, and the [end-session endpoint](#what-happens), tell the browser to forget the cookie when the request carried one. The next authorization answer makes a new one. So a person who signs out, or another person who signs in, changes it; a step-up of the same session changes it too, and the application asks again for nothing worse than a new `session_state` of the same session.

**A session that ends without the browser**, ended by an administrator, by a password reset or by a directory, or run out idle, keeps its browser state until the browser next reaches the authorization endpoint, which forgets it. Until then the iframe answers `unchanged`. A session that reaches its absolute end takes its cookie with it.

### `session_state`

**Which answers.** Every answer at the redirect address to a request whose scopes hold `openid`, once the request has been read in full: the answer with what it asked for, in every [response type](#response-types-and-modes) and [mode](#response-modes), and every error after that, `login_required`, `consent_required`, `access_denied` and `unmet_authentication_requirements` among them. It is the last parameter. A request refused by its checks, before it is read in full, gets none: until then it is not known to be a request of OpenID Connect. Nor does an answer at a redirect address that is not an `https://` or `http://` address, such as the private-use scheme of a native application: no page of the client can ask the iframe about it.

**The value** is made by the server for each answer, never stored:

```text
session_state = hex(SHA-256(client_id + " " + origin + " " + browser_state + " " + salt)) + "." + salt
```

| Part | What it is |
|---|---|
| `client_id` | The request's client |
| `origin` | The origin of the request's redirect address, as a browser writes it: the scheme, `://`, the host in lowercase, and `:` and the port only when the port is not the scheme's own, such as `https://app.example.com` or `https://app.example.com:8443` |
| `browser_state` | The browser state of the answer, as the cookie holds it; the empty text when there is none |
| `salt` | 16 random bytes in base64url, 22 characters, made for each answer |
| `hex` | Lowercase hexadecimal, 64 characters |

The text is encoded as UTF-8. The value holds no space, as the specification requires, and only one `.`.

### The `check_session_iframe`

`GET /tenants/{slug}/oauth2/check-session` answers a page of Hodor's with one script, which waits for messages:

1. **It reads the message**, a text of the client's identifier, one space and a `session_state`, split at the last space; the salt is what follows the last `.` of the `session_state`. A message that is not text, or that has no space, no `.` or an empty part, is answered `error`.
2. **It checks the caller's origin**, the origin the browser gives the message, against the client: it asks `GET /tenants/{slug}/oauth2/check-session/origin` with the parameters `client_id` and `origin`, once for each pair while the page is loaded. A caller that is not the client's, or an answer that fails, is answered `error`, and nothing is computed for it.
3. **It computes** the same SHA-256 the server did, with the browser's SubtleCrypto, from the client's identifier, the caller's origin, the browser state its cookie holds now, or the empty text, and the salt.
4. **It answers** the caller, at the caller's origin, `unchanged` when the result equals the `session_state`, and `changed` otherwise.

It does not check that the caller is the page that holds it: a relying party may ask from a frame of its own beside the iframe, as the conformance suite's does, and only the caller's origin decides.

**The page loads nothing** besides its one script: no style, no image, nothing of another origin. It is answered with status `200`, `Content-Type: text/html; charset=utf-8`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and no `X-Frame-Options`:

| Directive of its `Content-Security-Policy` | Why |
|---|---|
| `default-src 'none'` | Nothing loads but what follows |
| `script-src 'sha256-…'`, the base64 of the SHA-256 of the script | Only that script runs, as on [the page of `form_post`](#the-page-of-form_post) |
| `connect-src 'self'` | The script asks Hodor's own address about an origin, and nothing else |
| `base-uri 'none'`, `form-action 'none'` | The page has no base and no form |
| `frame-ancestors https:` | Any site served over HTTPS may frame it, which is what it is for. A page that is not served over HTTPS is not a secure context, where the browser's SubtleCrypto is missing, so it could not use the iframe anyway |
| `require-trusted-types-for 'script'`, `trusted-types 'none'` | The script writes no markup |

Every other page of Hodor's refuses to be framed; this one holds nothing else, and answers nothing but whether a value it is given matches.

### Whether an origin is the client's

`GET /tenants/{slug}/oauth2/check-session/origin?client_id=…&origin=…` answers the iframe:

```json
{ "registered": true }
```

`true` when the client is a client of the tenant, enabled, its application enabled, and `origin` is exactly the origin, written as above, of one of its redirect addresses; `false` otherwise, for a client that does not exist as for one of another tenant. A request without each parameter exactly once is answered `400` with `oauth.check_session_request_invalid`. The answer carries `Cache-Control: no-store` and no `Access-Control-Allow-Origin`, so only a page of Hodor's own, the iframe, can read it: another site cannot use it to learn a client's addresses.

### Bounds

| What | Bound |
|---|---|
| The browser state | 32 random bytes; one per browser and tenant |
| The salt of a `session_state` | 16 random bytes, new for each answer |
| The life of the cookie | Up to the session's absolute end |
| Asking whether an origin is the client's | Once per client and origin while the iframe is loaded |

### Ports

| Port | Purpose |
|---|---|
| `ClientStore`, `ApplicationStore` | Whether a client and its application are enabled, and the origins of its redirect addresses |
| `Digest` (kernel) | The SHA-256 of `session_state` |
| `RandomSource` (kernel) | A new browser state, and the salt of each `session_state` |

The HTTP layer finds the browser's session through the session context, as the authorization endpoint does, and reads and writes the cookie. Nothing is stored: the browser keeps the browser state, and the server computes `session_state` from it.

## Pairwise subject identifiers

Issue-98. A **pairwise** client knows a person by an identifier of its own sector, so that applications of different sectors cannot tell, by comparing what Hodor told them, that they share a person ([OpenID Connect Core, section 8](https://openid.net/specs/openid-connect-core-1_0.html#SubjectIDTypes)). A **public** client, every client unless chosen otherwise, knows the person by their user identifier, the same at every public client of the tenant. Why it is built this way is [Decision 0040](../../decisions/0040-pairwise-subjects.md).

### Subject types

| Subject type | `sub` | `sid` |
|---|---|---|
| `public` | The person's user identifier | The session's identifier |
| `pairwise` | The pairwise identifier of the person for the client's sector | The pairwise identifier of the session for the client's sector |

- **Only a client with `authorization_code` may be pairwise.** A client of client credentials alone names itself or its workload, never a person; a client with a principal therefore stays public. Another subject type, or `pairwise` without that grant, is refused with `oauth.client_subject_type_invalid`. A client with both grants is pairwise in what it is told about people, and its client credentials tokens still name the client.
- **Changing a client's subject type, or its sector, changes every identifier it is given from then on.** Tokens issued before keep what they say. An application that moves to another host and wants to keep its identifiers names a sector identifier address on the old host before it moves.

### The sector

A pairwise client's sector is a host, compared in lowercase, without its port:

1. the host of its [sector identifier address](#the-sector-identifier-address), when it has one;
2. otherwise the one host all its redirect addresses name: `app.example.com` for `https://app.example.com/callback` and `https://app.example.com:8443/other`, and `127.0.0.1` for `http://127.0.0.1:4000/callback`.

A pairwise client whose redirect addresses name more than one host, or one without a host (a private-use scheme such as `com.example.app:/callback`), has no sector without an address, and is refused with `oauth.client_sector_identifier_uri_required` ([Core, section 8.1](https://openid.net/specs/openid-connect-core-1_0.html#PairwiseAlg)). Clients of one host are one sector and know a person by the same identifier, whichever application they belong to.

### The sector identifier address

A sector identifier address is an HTTPS address that answers a JSON array of addresses, the redirect addresses its host agrees to ([OpenID Connect Registration, section 5](https://openid.net/specs/openid-connect-registration-1_0.html#SectorIdentifierValidation)):

```json
["https://app.example.com/callback", "https://other.example.net/callback"]
```

Hodor calls it, so it is checked as a [back-channel logout address](#the-back-channel-logout-address) is, and then fetched:

- **Its form**: one absolute HTTPS address, with a host, without a name and password or a fragment, at most 2000 characters, all of them printable ASCII without spaces, kept exactly as it was given. Otherwise `oauth.client_sector_identifier_uri_invalid`, which is also the answer for an address on a public client.
- **Its destination**, through the `DestinationCheck` port: an address that may not be called is refused with `oauth.client_sector_identifier_uri_forbidden`, a name that resolves to nothing with `oauth.client_sector_identifier_uri_unresolvable`.
- **Its document**, fetched with `GET` through the guarded outbound client, with `accept: application/json`: 10 seconds at most, 64 kibibytes at most, no redirect followed. No answer, a status other than 200 to 299, or a longer answer is `oauth.client_sector_identifier_uri_unreachable`; an answer that is not a JSON array of strings is `oauth.client_sector_identifier_uri_document_invalid`; a redirect address of the client missing from it is `oauth.client_sector_identifier_uri_mismatch`, comparing character for character. No message repeats the address or what it answered.
- **When.** When a pairwise client is created with an address, and when a change gives it a new address, new redirect addresses or the pairwise subject type while it has one. A change of anything else fetches nothing. The document is never fetched again later, at a sign-in or otherwise: only the address's host is used.
- **The development exception** (`HODOR_OUTBOUND_DEVELOPMENT_HOSTS`) is accepted over plain HTTP, as the guarded client accepts it. Nowhere real has any.

### The identifier

```text
sub = base64url( HMAC-SHA-256( pairwise secret, "hodor.pairwise.sub" 0x00 tenant 0x00 sector 0x00 user ) )
sid = base64url( HMAC-SHA-256( pairwise secret, "hodor.pairwise.sid" 0x00 tenant 0x00 sector 0x00 session ) )
```

The tenant, the user and the session are their 16 bytes, the sector its text in lowercase, and base64url is written without padding: 43 characters. One person and one sector give the same `sub` every time; another sector, another person or another tenant gives another, and nothing about the person can be learned from it without the secret ([Core, section 8.1](https://openid.net/specs/openid-connect-core-1_0.html#PairwiseAlg) suggests a hash with a secret salt; an HMAC is that construction done as it should be).

**The pairwise secret.** One per tenant: 32 random bytes from the operating system, made the first time the tenant issues a token to a pairwise client, and kept in `oauth.pairwise_secret` sealed by the tenant's secret box with the purpose `oauth.pairwise_secret` ([secrets at rest](../../security/secrets-at-rest.md)). Two servers that make it at the same moment both keep the one stored first. It is sealed again with the other secrets by `hodor-cli secrets reseal`, and never replaced: a new secret would change every pairwise identifier of the tenant. A stored secret that does not open makes the request fail, `server_error` at the token endpoint and a failed attempt for a logout token, never a new secret.

### Where a pairwise identifier goes

Everything a pairwise client is given names the person by the pairwise identifier of its sector, so that nothing it reads gives the user identifier away:

| Where | What |
|---|---|
| [The ID token](#the-id-token) | `sub` and `sid` |
| [The access token](#the-access-token), from a code and from a refresh | `sub`: the client can read its access token, a JSON Web Token |
| [UserInfo](#userinfo) | `sub`, the token's own, which is the ID token's |
| [Introspection](#introspection) | `sub` of an access token, its own; of a refresh token, the pairwise identifier of the family's person for the client |
| [Token exchange](#token-exchange) | The new token keeps the subject token's `sub`, so an agent given a pairwise client's token, and the audience it exchanges it for, know the person by that client's identifier |
| [The logout token](#the-logout-token) | `sub` and `sid`, computed for the client at each attempt |

A resource server that receives a pairwise client's access token sees that identifier too. It is not a user identifier: the [Authorization API](authorization.md#the-authorization-api), roles and their assignments name people by their user identifier, and know nobody by a pairwise one. A tenant whose resource servers decide about people through the Authorization API keeps the clients whose tokens reach them public.

Pairwise identifiers stop `sub` and `sid` from being compared. The claims a person lets an application read, such as an email address or `groups`, still let two applications that read them tell they share a person.

### Where a pairwise identifier comes back

Hodor never reads a person from a pairwise identifier; there is no table of them to read one from.

- **An access token** presented at UserInfo or as the subject token of an exchange is read through its record in [the register](#the-register-of-access-tokens): the record names the grant, the grant names the person. A token made by exchange names the grant of the token it came from.
- **An `id_token_hint`** at [the end-session endpoint](#what-happens) is compared with the browser's session: its `sub` and `sid` with the identifiers of the session's person and of the session as the hint's client knows them, pairwise or public.

Inside Hodor nothing changes: grants, consents, refresh token families, logout deliveries, roles, the Authorization API, audit events and webhooks name the person by their user identifier, so an administrator follows a person whatever their applications see.

### Ports

| Port | Purpose |
|---|---|
| `PairwiseSecretStore` | Find the tenant's sealed pairwise secret; store one unless the tenant has one already |
| `HmacSha256` | HMAC-SHA-256, from the crypto adapter |
| `SecretBox` (kernel) | Seals and opens the pairwise secret |
| `RandomSource` (kernel) | The bytes of the pairwise secret |
| `DestinationCheck`, `HttpClient` (kernel) | Check and fetch a sector identifier address; the guarded client |

The `PairwiseSubjects` use case joins them and is given to the token endpoint, the end-session endpoint and the worker's sender of logout tokens. Without it, each refuses to name a person to a pairwise client rather than name them by their user identifier.

### Storage

`oauth.pairwise_secret` is a tenant table under row-level security.

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key; the tenant is unique, so a tenant has one secret |
| `sealed_secret` | `bytea` | The sealed secret, listed among the columns that `hodor-cli secrets reseal` seals again |
| `created_at` | `timestamptz` | |

`oauth.client` gains `subject_type` and `sector_identifier_uri` ([storage of clients](#oauthclient)).

## Consent

Issue-62. A person is asked before a third-party application gets access to their account, and what they agreed to is remembered, can be withdrawn, and runs out ([Requirement-OAuth-09](../../product/requirements.md)). Clients of first-party applications are not asked: the tenant runs them, and its administrator decided that when the application was registered.

### What a consent is

A **consent** is what one person agreed to for one client: a set of scopes and the audiences of the resource servers they are for. A person has at most one consent per client.

| Field | Meaning |
|---|---|
| User, client | Whose and for which client. Together they identify the consent |
| Scopes | The scopes agreed to. `offline_access` is never kept: it is asked every time, as the next section says |
| Audiences | The audiences of the resource servers the scopes were agreed for |
| Given at | When the person last agreed |
| Expires at | Given at plus the client's consent lifetime |
| Withdrawn at, withdrawn by | When it was withdrawn, and whether by the `person` or an `administrator` |

**Agreeing again** to a consent that stands adds the new scopes and audiences to the old ones, and its expiry starts again from that moment. Agreeing after a consent expired or was withdrawn starts it over with only what was asked for.

**The consent lifetime** is part of the client's [token policy](#token-policy): 365 days unless an administrator changes it, from 1 to 730 days.

**Every change is kept in a history**: each time a person agrees, refuses, or a consent is withdrawn, one row records who, which client, what scopes and audiences, by whom and when. The history is never changed or removed by the application.

### When a person is asked

A checked request for a person who is signed in and whose session is enough then decides whether to ask:

| Situation | What happens |
|---|---|
| The client's application is first party, the client did not [register itself](#the-registration-endpoint), and `prompt` does not hold `consent` | No question: a code is issued |
| `prompt` holds `consent` | The person is asked, whatever they agreed to before |
| The request holds `authorization_details`, for any client, first-party included (Issue-197) | The person is asked, every time: [details](#what-the-person-is-asked) describe one transaction, and no consent that stands covers them |
| The scopes hold `offline_access`, for a third-party client | The person is asked, every time ([OpenID Connect Core, section 11](https://openid.net/specs/openid-connect-core-1_0.html#OfflineAccess)): letting an application go on without the person is decided each time it is asked for |
| The person's consent for the client stands, has not expired, and holds every scope and audience of the request | No question: a code is issued |
| Anything else | The person is asked |

A request that must ask, with `prompt=none`, is answered `consent_required` at the redirect address ([OpenID Connect Core, section 3.1.2.6](https://openid.net/specs/openid-connect-core-1_0.html#AuthError)).

### Asking

Asking uses the same pending request as signing in ([signing in and coming back](#signing-in-and-coming-back)), with the person it is for:

1. The checked request is stored as a pending authorization request that **waits for consent**, with the user and the session it is for, and the browser gets the `__Secure-hodor_authorization` cookie as for a sign-in.
2. The browser is sent to the consent page, `/tenants/{slug}/account/consent`, of [the hosted pages](../hosted-pages.md#asking-for-consent).
3. The page reads what to show from `GET /tenants/{slug}/interaction/consent` and sends the person's answer to `POST /tenants/{slug}/interaction/consent` ([the interaction interface](../../api/interaction-api.md#consent)). Both need the browser's cookie and its session to be the one the request waits for; the answer needs the session's CSRF token and passes the origin check.
4. The answer is recorded on the pending request, once: a second answer is refused. Agreeing records the consent at once. The interface answers `{"continue": "/tenants/{slug}/oauth2/authorize/resume"}` either way.
5. The resume address takes the pending request as for a sign-in. A request that waits for consent is answered by its answer: agreed, a code is issued; refused or never answered, `access_denied` at the redirect address. The person must still be signed in with the same session; another session, or none, is `access_denied` as well.

When the person must sign in first, they sign in, the request is resumed, and only then is the question decided: the request is kept again, waiting for consent, for the person who signed in.

### What the page shows

`GET /interaction/consent` gives the page:

- the name of the **application**, as its administrator registered it;
- each **scope** asked for: for a scope of OpenID Connect, or `groups`, its name, which the page words in the person's language; for a scope of a resource server, the description the resource server gives, as written by the tenant's administrator, with the resource server's name;
- whether the request asks for **offline access**, so that the page says the application will keep access when the person is not there;
- from Issue-197, each **authorization detail**: its type's name and summary in the person's language, with the client's values set apart as values, and every member the client sent, folded ([what the person is asked](#what-the-person-is-asked)).

It never shows the redirect address or anything else a client an administrator made chose, so that such a client cannot put words on Hodor's page.

**A client that registered itself** (Issue-133, [Decision 0080](../../decisions/0080-the-registration-endpoint.md)) chose everything about itself, and no administrator vouched for any of it. All the registered clients of a tenant belong to one application, whose name says nothing of which one asks, so the page shows instead:

- the client's own name, its `client_name`, with a sentence saying that the application gave this name itself and that the tenant has not checked it;
- its logo, from its `logo_uri`, loaded by the person's browser without a referrer; the pages' content security policy lets images come from any HTTPS address for it;
- links to its home page, privacy policy and terms of service, its `client_uri`, `policy_uri` and `tos_uri`, each when it has one, opened in a new tab without a referrer.

The account page's list of consents names a registered client by its own name too.

### The history a person reads

A person reads their own history on the account page, through `GET /tenants/{slug}/interaction/consents/history` ([the interaction interface](../../api/interaction-api.md#the-persons-consents)): their latest 100 entries, newest first, each with the client named as the list of consents names it, what happened, the scopes, by whom and when (Issue-176). The audiences are not shown. Only their own entries, of the tenant of the address, are read; the history is not changed by reading it.

### Withdrawing a consent

A consent is withdrawn by the person, at `DELETE /tenants/{slug}/interaction/consents/{client_id}`, or by an administrator of the tenant, at `DELETE /api/v1/administration/users/{user_id}/consents/{client_id}` ([the administration interface](../../api/admin-api.md#consents)).

Withdrawing a consent **revokes every active grant of the person for that client**, with the reason `consent_withdrawn`. A refresh token family stops working when its grant is revoked ([what ends a family](#what-ends-a-family)), so no refresh token of those grants is accepted again; and an access token whose grant is revoked is no longer in force, so introspection answers it inactive and UserInfo refuses it ([the register of access tokens](#revocation-introspection-and-metadata)). A resource server that checks tokens on its own, without introspection, accepts one until it expires, five minutes unless the client's policy says otherwise.

The next request of the client for that person asks again.

### Events

| Event type | When |
|---|---|
| `oauth.consent_given` | A person agreed. It carries the client, the user and the scopes agreed to |
| `oauth.consent_refused` | A person refused. It carries the client and the user |
| `oauth.consent_withdrawn` | A consent was withdrawn. It carries the client, the user and `by`: `person` or `administrator` |

Withdrawing also records `oauth.grant_revoked` for each grant it revokes. No event carries more of the person than their identifier.

### Ports

| Port | Purpose |
|---|---|
| `ConsentStore` | Load a person's consent for a client; store it; list a person's consents; append to the history; read a person's latest entries of the history |
| `AuthorizationRequestStore` | As for a sign-in, and record the answer to a request that waits for consent, only if it has none |
| `GrantStore` | As before, and list a person's active grants for a client |

### Storage

| Table | Holds |
|---|---|
| `oauth.consent` | `tenant_id`, `user_id`, `client_id` (the key, with the tenant), `scopes`, `audiences`, `given_at`, `expires_at`, `withdrawn_at`, `withdrawn_by` |
| `oauth.consent_history` | `tenant_id`, `id`, `user_id`, `client_id`, `action` (`given`, `refused` or `withdrawn`), `scopes`, `audiences`, `by_whom` (`person` or `administrator`), `at`; from migration 0203, `authorization_details`, the details the person allowed or refused. The application may add rows and read them, never change or remove them |

Both are tenant tables under row-level security, and reference their client with the tenant. `oauth.authorization_request` gains the user and the session a request waits for consent for, and the answer, `agreed` or `refused`. `oauth.client` gains `consent_seconds`, the consent lifetime.

## Claim mappers

Issue-99. A **claim mapper** adds one claim to the tokens of one client: taken from what Hodor knows of the person, from their groups, from the organization they signed in for, or written as a constant. Its rules are checked when it is saved, so that no token is ever refused or cut because of it ([Decision 0041](../../decisions/0041-claim-mappers.md)).

### What a mapper is

| Field | Meaning |
|---|---|
| Identifier | A `ClaimMapperId` |
| Client | The client whose tokens it writes into. It never changes |
| Claim | The name of the claim: 1 to 128 printable ASCII characters other than a space, a double quote and a backslash, as a scope is written. Not a [reserved name](#names-a-mapper-may-not-use), and unique among the client's mappers, both compared without regard to case |
| Targets | One or more of `id_token`, `access_token` and `userinfo`: which of the client's tokens get the claim |
| Scope | Optional. When given, the claim is added only when the scopes of the token hold this scope, which must be one the client may ask for |
| Source | Where the value comes from; see [sources](#sources) |

A client has at most 20 mappers. Mappers are kept with their client and go with it.

### Sources

| Source | Written as | The value | The largest value |
|---|---|---|---|
| An attribute of the person | `{"kind": "attribute", "attribute": "…"}` | `display_name`: the display name. `username`: the primary username. `email`: the primary email address. `email_verified`: whether the primary email address is verified, a boolean. `locale`: the language tag. And each [standard claim](identity.md#standard-claims) by its name: `given_name`, `family_name`, `middle_name`, `nickname`, `profile`, `picture`, `website`, `gender`, `birthdate`, `zoneinfo`, `phone_number`, `phone_number_verified`, a boolean, and `address`, an object of the parts the person has, as UserInfo writes it. The claim is left out when the person has no such value, `email_verified` when they have no address and `phone_number_verified` when they have no number | `display_name` 802 bytes, `username` 258, `email` 1018, `email_verified` 5, `locale` 142; `given_name`, `family_name`, `middle_name` and `nickname` 802 each, `profile`, `picture` and `website` 1026, `gender` 202, `birthdate` 12, `zoneinfo` 66, `phone_number` 33, `phone_number_verified` 5, `address` 3372 |
| A custom attribute of the person | `{"kind": "custom_attribute", "attribute": "…"}` | The person's value of the tenant's [custom attribute](identity.md#custom-attributes) of that name, as its type writes it: a text or a date as a string, an integer as a number, a boolean as itself. Left out when the person has no value, or the tenant's schema has no attribute of that name. The name follows the rule of an attribute's name; it is not checked against the schema when the mapper is saved, since the schema can change after | 802 bytes, the largest value any attribute can hold, whatever the schema says, so that no change of the schema can make the client's mappers cross [their bound](#the-bound-on-a-token) |
| The person's groups | `{"kind": "groups"}` | The identifiers of the person's [effective groups](identity.md#groups-inside-groups), sorted, as the [`groups` claim](#the-groups-claim) names them. Left out for a person in more than 100 | 3901 bytes |
| Membership of one group | `{"kind": "group_member", "group_id": "…"}` | `true` when the group is one of the person's effective groups, `false` otherwise. The group must be one of the tenant's when the mapper is saved; a group deleted later makes it `false` | 5 bytes |
| The organization of the sign-in | `{"kind": "organization", "attribute": "id"}` or `"name"` | The identifier or the name of the [organization of the sign-in](#the-organization-of-a-sign-in). Left out when the sign-in named none, or the organization is gone | `id` 38 bytes, `name` 402 |
| A constant | `{"kind": "constant", "value": …}` | The value as given: any JSON value but `null`, at most 1024 bytes as Hodor writes it | Its own size |

The largest value of a text is four bytes for each character the identity context allows it, plus its two quotes: a display name has at most 200 characters, a username 64, an email address 254 and an organization's name 100. A text the identity context holds to printable ASCII, as an address of a page, a birth date, a time zone and a telephone number are, is one byte for each character and its two quotes. The largest address is each part's largest text, with its name, the colons, the commas and the two braces. A locale has no length of its own in the identity context; a mapper writes one of at most 35 characters, the length [RFC 5646](https://www.rfc-editor.org/rfc/rfc5646#section-4.4.1) asks every implementation to hold. **A value is never written larger than its largest value**: one that would be, which only a locale longer than 35 characters or the escaping of unusual characters can make, leaves the claim out.

Every value is read when the token is issued, in the tenant of the token, from the person the token is about: the attributes and custom attributes through the `PersonClaimSources` port, the groups and the organization through `PersonMemberships` and `PersonClaimSources`. A person taken out of a group loses it from the next token.

### Names a mapper may not use

A mapper may not name a claim Hodor sets, nor one a specification Hodor follows gives a meaning to in these tokens, compared without regard to case:

`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `auth_time`, `nonce`, `acr`, `amr`, `azp`, `at_hash`, `c_hash`, `s_hash`, `sid`, `scope`, `client_id`, `cnf`, `act`, `may_act`, `events`, `org_id`, `groups`, `principal_kind`, `authorization_details` (from Issue-197), `name`, `preferred_username`, `locale`, `updated_at`, `email`, `email_verified`, `given_name`, `family_name`, `middle_name`, `nickname`, `profile`, `picture`, `website`, `gender`, `birthdate`, `zoneinfo`, `phone_number`, `phone_number_verified`, `address`, `_claim_names`, `_claim_sources`.

The names of the standard claims were added when UserInfo began to answer them ([Decision 0065](../../decisions/0065-where-the-standard-claims-come-from.md)). A mapper stored earlier under one of them is kept, and writes nothing: a reserved name is never written by a mapper, whatever is stored. Its administrator gives it another name.

These are every claim of [the ID token](#the-id-token), [the access token](#the-access-token) and [UserInfo](#userinfo), and the registered claims of JSON Web Tokens, OpenID Connect, token exchange and proof of possession that a reader checks. A mapper that names one is refused with `oauth.claim_mapper_name_reserved`.

### The bound on a token

The claims the mappers of one client add to one target are at most **4096 bytes** as JSON writes them, in the worst case. Each mapper's worst case is the largest value of its source plus its name, its two quotes, the colon and the comma that separate it. When a mapper is created or changed, the worst cases of every mapper of the client that names a target, the new or changed one included, are added up for each target; if any target would pass 4096 bytes, the mapper is refused with `oauth.claim_mapper_token_too_large`, which says the target and the sum, and nothing is stored.

Since no value is written larger than its worst case, the bound holds for every token the mappers ever write into: a token is never refused or cut when it is issued. The claims a client asks for the ID token through [the `claims` parameter](#the-claims-parameter) share the bound with the mappers' claims of the ID token, which count first; one that would cross it is left out. One mapper of the person's groups, 3901 bytes and its name, fits; two into the same target do not. Hodor's own claims are bounded by their own rules, such as the hundred groups of the `groups` claim.

### What mappers apply to

| Token | Mappers |
|---|---|
| The ID token of a code | Those that name `id_token` |
| The access token of a code, and of a refresh | Those that name `access_token`, read again at every refresh |
| The answer of UserInfo | Those of the client the access token was issued to that name `userinfo` |
| An access token of client credentials | None: nobody signed in |
| An access token of [the JWT bearer grant](#the-access-token-of-an-assertion) | None: nobody signed in at Hodor |
| An access token made by [token exchange](#token-exchange) | None, of the person's client or of the agent's: it is issued to another client, for another audience |
| The answer of [introspection](#introspection) | None: it answers its own members only |

Each applies only when its scope, if it has one, is among the scopes of the token. A mapper adds its claim after Hodor's own and never replaces one: its name cannot be one Hodor writes. Two mappers of one client never write one claim, since their names differ, so the order they are applied in, by claim name, changes nothing.

### Operations

| Use case | What it does |
|---|---|
| Create a mapper | Checks it against every rule above, the bound with the client's other mappers included, under a lock of the client, and stores it |
| Replace a mapper | The same, for every field but the client |
| Delete a mapper | |
| Read and list | A mapper of a client, or every mapper of a client by claim name |

Administrators reach them through [the administration interface](../../api/admin-api.md#claim-mappers), under `/clients/{client_id}/claim-mappers`, with the permissions of clients, `applications:read` and `applications:write`, and through `hodor-cli client mapper`. Both check, through the identity context, that the group a `group_member` mapper names is one of the tenant's, and refuse any other with `oauth.claim_mapper_group_unknown`.

| Command | What it does |
|---|---|
| `hodor-cli client mapper add --tenant acme --client … --claim department --target id_token --target userinfo --source groups` | Creates a mapper and prints `mapper <id>`. `--target` is given once per target; `--source` is `attribute` with `--attribute`, `groups`, `group_member` with `--group`, `organization` with `--attribute id` or `name`, `constant` with `--value`, written as JSON, or `custom_attribute` with `--attribute` and the name of one of the tenant's [custom attributes](identity.md#custom-attributes); `--scope` names its scope |
| `hodor-cli client mapper list --tenant acme --client …` | One line per mapper: identifier, claim, targets separated by commas, source (`attribute:display_name`, `groups`, `group_member:<group>`, `organization:name`, `constant`), and scope, or `-` |
| `hodor-cli client mapper remove --tenant acme --client … --id …` | Deletes a mapper and prints `removed <id>` |

| Refusal | Code |
|---|---|
| The claim is not written as a scope is | `oauth.claim_mapper_name_invalid` |
| The claim is a reserved name | `oauth.claim_mapper_name_reserved` |
| Another mapper of the client has the claim | `oauth.claim_mapper_name_taken` |
| No target, or a target given twice or unknown | `oauth.claim_mapper_targets_invalid` |
| An unknown source or attribute, or a constant that is `null` or larger than 1024 bytes | `oauth.claim_mapper_source_invalid` |
| A scope the client may not ask for | `oauth.claim_mapper_scope_not_allowed` |
| The group is not one of the tenant's | `oauth.claim_mapper_group_unknown` |
| The client would have more than 20 | `oauth.claim_mappers_too_many` |
| The bound of a target would be passed | `oauth.claim_mapper_token_too_large` |
| No such client, or no such mapper of it | `oauth.client_not_found`, `oauth.claim_mapper_not_found` |
| Someone else changed the mapper at the same moment | `oauth.claim_mapper_modified_concurrently` |

### Events

| Event type | When |
|---|---|
| `oauth.claim_mapper_created`, `oauth.claim_mapper_changed` | A mapper was created or replaced. They carry the mapper, its client, the claim, the targets and the kind of source, never a constant's value |
| `oauth.claim_mapper_deleted` | A mapper was deleted. It carries the mapper, its client and the claim |

### Ports

| Port | Purpose |
|---|---|
| `ClaimMapperStore` | Store, replace, delete and load a client's mappers; take the lock of a client in the unit of work of a change |
| `PersonClaimSources` | The attributes of a person, and the name of an organization, from the identity context. The server implements it |
| `PersonMemberships` | The person's effective groups, as for the `groups` claim |

### Storage

`oauth.claim_mapper` holds `tenant_id`, `id` (the key, with the tenant), `client_id`, referenced with the tenant so that mappers go with their client, `claim`, `claim_normalized` (its lowercase form, unique per client), `targets` (`text[]`), `scope`, `source` (`jsonb`), `created_at`, `updated_at` and `version`. Check constraints keep the claim's length, the targets to the three, the source an object with a known `kind`, `custom_attribute` among them since migration 0162, and a constant to 2048 bytes as PostgreSQL writes it, which holds every constant of 1024 bytes as Hodor writes it. It is a tenant table under row-level security (migration 0072). The lock of a client is a `SELECT … FOR UPDATE` of its row of `oauth.client`.

## Client registration

Issue-132. A tenant may let clients register themselves ([Decision 0049](../../decisions/0049-dynamic-client-registration.md)), and it chooses who may and what they may become ([Decision 0075](../../decisions/0075-the-registration-settings-of-a-tenant.md)). This section specifies what an administrator sets, built in Issue-132: whether registration is on, the application registered clients belong to, the ways a registration may be allowed, the registration policy that bounds every registration, and initial access tokens; and the registration endpoint that reads all of it, `{issuer}/oauth2/register`, built in Issue-133 ([Decision 0080](../../decisions/0080-the-registration-endpoint.md)); and reading, changing and removing a registration with its registration access token, at `{issuer}/oauth2/register/{client_id}`, built in Issue-134 ([Decision 0084](../../decisions/0084-managing-a-registration.md)); and software statements with the issuers a tenant trusts, built in Issue-135 ([Decision 0085](../../decisions/0085-software-statements-and-the-issuers-a-tenant-trusts.md)). Keys at a client's `jwks_uri` are Issue-136.

### The settings of a tenant

| Setting | Meaning | Unless set |
|---|---|---|
| On | Whether clients may register themselves in the tenant | Off |
| Application | The application every registered client belongs to: one of the tenant's, never first party. Required while registration is on | None |
| Ways | Which ways may allow a registration, one or more of `initial_access_token`, `software_statement` and `open`; see [the ways](#the-ways-a-registration-is-allowed). At least one while registration is on | `initial_access_token` |
| Most clients | How many clients the application of registered clients may hold, from 1 to 1000, whoever made them. Every other application keeps its bound of 20 | 100 |
| Policy | What a registration may ask for; see [the registration policy](#the-registration-policy) | The defaults below |

**Off unless the tenant turns it on.** A tenant that never set them reads the settings above, off. While registration is off:

- the discovery document names no `registration_endpoint`, and the registration address answers `404`, as an address that does not exist does;
- no initial access token can be made, and every one already made is refused when presented, without being spent;
- nothing else changes: the tokens are kept, so that turning registration on again makes each token that has not expired, been revoked or been used up work again, and so are the other settings when the change that turns registration off keeps them, as `hodor-cli client-registration off` does.

**Every setting is checked at once**, and a change that breaks one changes nothing: an application that is not one of the tenant's, or is first party, or none while registration is on, is refused with `oauth.client_registration_application_invalid`; no way while registration is on, or `open` among the ways while registration is on in a tenant that holds a client of a [security profile](#security-profiles), with `oauth.client_registration_ways_invalid`; most clients outside 1 to 1000 with `oauth.client_registration_most_clients_invalid`; a policy that breaks a rule of its own with `oauth.client_registration_policy_invalid`, which says the rule. Settings are replaced as a whole, with optimistic locking: a change made from a copy someone else has changed since is refused with `oauth.client_registration_modified_concurrently`.

**The application of registered clients is third party**, so that the person a registered client signs in is always asked for [consent](#consent). It stays an ordinary application: its administrator sees its clients with every other, and disables it to stop them all. Making it first party afterwards does not make a registered client first party: the registration endpoint records on each client that it registered itself, and consent is asked for it whatever its application says. The bound of most clients is the registration endpoint's ([bounds of registration](#bounds-of-registration)); a client made by hand is held to the bound of 20 of every application, counting every client the application holds, so an administrator who wants clients of their own makes them in another application.

### The ways a registration is allowed

| Way | What the request carries | Accepted when |
|---|---|---|
| `initial_access_token` | `Authorization: Bearer` with an [initial access token](#initial-access-tokens) of the tenant ([RFC 7591, section 3](https://www.rfc-editor.org/rfc/rfc7591#section-3)) | The token is accepted by [the rules below](#when-an-initial-access-token-is-accepted) |
| `software_statement` | `software_statement` in the body, a JSON Web Token signed by an issuer the tenant trusts ([RFC 7591, section 2.3](https://www.rfc-editor.org/rfc/rfc7591#section-2.3)) | The statement is accepted by [the rules below](#when-a-software-statement-is-accepted) |
| `open` | Nothing | While the tenant holds no client of a [security profile](#security-profiles). Anyone who can reach the tenant may register, within the policy. A tenant that serves real people should prefer the other two |

**Open registration stops beside a profile.** While the tenant holds any client of a security profile, a request with neither a token nor a statement is refused as where `open` is not allowed, `401` with `oauth.initial_access_token_required`, whatever the settings say; the other two ways go on ([Decision 0102](../../decisions/0102-finishing-dpop-security-profiles-and-encryption.md#open-registration-stops-while-a-tenant-holds-a-client-of-a-profile)).

A request that carries an initial access token is allowed by that token or by nothing: it is never taken for an open registration, or for one allowed by a statement, even where those are allowed. A request without a token that carries a statement is allowed by the statement or by nothing. A statement is read only where the tenant allows the way `software_statement`: anywhere else, a request that carries one is refused with `oauth.software_statement_unapproved`, even with a good token. A statement that comes with a token must be accepted too, and [its claims win](#what-a-statement-says) as they do without one. Whichever way allows a registration, [the registration policy](#the-registration-policy) applies in full: one policy for the tenant, the same for every way.

### The registration policy

A policy is a set of limits an administrator writes. Every registration and every change of one is checked against all of them, whichever way allowed it.

| Limit | What a registration may name | Unless set |
|---|---|---|
| Grants | Its `grant_types`, among `authorization_code`, `refresh_token` and the backchannel authentication grant `urn:openid:params:grant-type:ciba`. `client_credentials` and the token exchange grant are never registered, so a registered client never acts as a workload. One or more; `refresh_token` only with `authorization_code` or the backchannel authentication grant | `authorization_code` |
| Response types | Its `response_types`, among the [response types](#response-types-of-a-client) Hodor answers: `code`, `id_token`, `code id_token` and `none`, the words of a type in any order. One or more, each once. A type that returns an access token, `token`, `id_token token`, `code token` or `code id_token token`, is never allowed, `oauth.client_registration_policy_invalid`: it needs [the mark](#the-mark-for-access-tokens-through-the-browser) of an administrator, which a client that registers itself never has ([Decision 0083](../../decisions/0083-the-mark-for-access-tokens-through-the-browser.md)) | `code` |
| Scopes | The scopes it may ask for: 1 to 50, each written as [a scope](#scopes-a-client-may-ask-for) is, each once. `groups`, `offline_access` and the scopes of a resource server are allowed only when listed, as every other scope is | `openid`, `profile`, `email` |
| Authentication methods | Its `token_endpoint_auth_method`, among `client_secret_basic`, `client_secret_post`, `private_key_jwt` and `none`, each once. `none` makes a public client, which only a policy that lists it allows. The methods of workloads, `spiffe_jwt`, `tls_client_auth`, `spiffe_x509` and `linkerd_identity`, are never registered | `client_secret_basic`, `private_key_jwt` |
| Subject types | Its `subject_type`, `public`, `pairwise` or both | `public` |
| Hosts | Any host, or a list of 1 to 50 hosts: every address the registration names, whatever its member, must have one of them as its host, compared exactly. A host is written in lowercase as an address writes it, without a port: a name of letters, digits, `.` and `-`, at most 253 characters, or an IP address, version 6 in brackets. An address without a host, such as one of a private-use scheme, is allowed only where any host is | Any host |
| Confidential clients without PKCE | `confidential_clients_without_pkce`, `true` or `false`: whether a confidential client that registers itself is made with `require_pkce` off. A public client always uses PKCE, whatever this says, and nothing the registration sends changes it. Not a limit on what a registration names, so no registration is refused for it. For a tenant that runs the conformance suite's Dynamic plan, which sends no code challenge ([Decision 0089](../../decisions/0089-confidential-clients-registered-without-pkce.md)). While registration is on, `true` is a finding of the [security posture](../../api/admin-api.md#the-security-posture), `registration_without_pkce` | `false` |

The policy also decides what no administrator can change: a registered client is never first party, and its person is always asked for consent. What a registration may be beyond these limits is what [a client may be](#what-a-client-may-be): the policy narrows, it never widens.

A registration that names something the policy does not allow is refused, and nothing is stored, with a code that names the limit: `oauth.registration_grant_not_allowed`, `oauth.registration_response_type_not_allowed`, `oauth.registration_scope_not_allowed`, `oauth.registration_method_not_allowed`, `oauth.registration_subject_type_not_allowed` or `oauth.registration_host_not_allowed`. The registration endpoint answers each as `invalid_client_metadata`, and a redirect address whose host is not allowed, which it checks first with `oauth.registration_redirect_host_not_allowed`, as `invalid_redirect_uri` ([refusals](#refusals)). The check is the domain function `check_registration`, given what a registration names; changing the policy changes no client already registered, and applies from the next registration or change of one.

### Initial access tokens

An initial access token is what an administrator hands to a developer, who presents it to register a client.

| Property | Rule |
|---|---|
| Shape | The text `hodor_iat_` followed by 64 lowercase hexadecimal characters: 32 random bytes from the operating system. Secret scanning tools recognize it by the pattern `hodor_iat_[0-9a-f]{64}` ([recognizing a key](credential.md#recognizing-a-key)) |
| Storage | Only the SHA-256 of the token, unique in the tenant. The token is returned once, when it is made, and never again; its last four characters are kept as a **hint**, so that an administrator can tell tokens apart |
| Name | 1 to 100 characters without control characters, for administrators: whom it was handed to |
| Lifetime | 1 hour to 90 days; 7 days unless chosen. There is no token that does not expire |
| Registrations | How many registrations it allows, 1 to 1000; 1 unless chosen |
| Used | How many registrations it has allowed, and when it last allowed one |
| Status | `active`, `expired`, `used_up` (it allowed every registration it may) or `revoked` |
| How many | A tenant holds at most 100 tokens that are active |

A token is made only while registration is on and allows `initial_access_token`; otherwise the request is refused with `oauth.client_registration_off` or `oauth.initial_access_tokens_not_allowed`, and a hundred and first active token with `oauth.too_many_initial_access_tokens`. **Revoking** a token ends it at once; revoking is final, and revoking a revoked token changes nothing. A token is never changed otherwise: one that should allow more registrations or live longer is replaced by a new one.

A token allows a registration only. Reading, changing or removing that registration takes its [registration access token](#the-registration-access-token), never an initial access token.

#### When an initial access token is accepted

The registration endpoint asks before it registers anything: once without spending, before it calls any address of the registration, and again in the unit of work that stores the client, which spends ([what a registration goes through](#what-a-registration-goes-through)). A token is accepted only when all of these hold, and refused in one way otherwise, `oauth.initial_access_token_invalid`, whatever the reason:

- registration is on in the tenant of the address, and allows `initial_access_token`;
- the value has the shape of a token, and its hash is a token of this tenant. A token of another tenant is not known here, and a value without the shape matches nothing, and nothing is computed or looked up for it;
- it is not revoked, it has not expired, and it has allowed fewer registrations than it may.

Accepting it spends one registration and records when. The token's row is locked while it is spent, so that two registrations at the same moment cannot spend one registration twice, and a registration that is refused later in the same unit of work spends nothing. A request without a token is accepted only where registration is on and allows `open`; otherwise it is refused with `oauth.initial_access_token_required`, and where registration is off every request is refused with `oauth.client_registration_off`, which the endpoint answers as `404`.

### Software statements

Issue-135 ([Decision 0085](../../decisions/0085-software-statements-and-the-issuers-a-tenant-trusts.md)). A software statement is a JSON Web Token that someone a tenant trusts, such as the operator of an ecosystem, signs to say what a piece of software may register as. A client sends it in `software_statement` with its registration ([RFC 7591, section 2.3](https://www.rfc-editor.org/rfc/rfc7591#section-2.3)).

#### The issuers a tenant trusts

A tenant names the issuers whose statements it accepts. An issuer of one tenant is unknown to every other, even one that names the same `iss`.

| Property | Rule |
|---|---|
| Issuer | The text a statement's `iss` must hold, compared exactly: 1 to 2000 characters without control characters, an address or a name as the ecosystem writes it. Once per tenant |
| Name | 1 to 100 characters without control characters, for administrators |
| Keys | 1 to 5 public keys, each checked as [a client's key](#keys) is: a `kid` once among them, no private part, an accepted kind |
| Key set address | In place of keys, never with them: an HTTPS address, checked as a client's [key set address](#keys-at-the-clients-address) is, and for a public destination by the guarded outbound client when the issuer is named |
| How many | A tenant names at most 20 issuers |

An issuer is named, read and removed; it is never changed. An issuer whose keys change publishes them at a key set address, or is removed and named again. Removing an issuer stops its statements at once and changes no client already registered. Issuers may be named while registration is off, and whatever the ways: they are read only where the way `software_statement` is allowed.

The keys at an issuer's key set address are fetched and kept as [a client's are](#keys-at-the-clients-address), by the same `ClientKeySets` of the server, for the tenant, the issuer and the address: through the guarded outbound client, for an hour at most, fetched again before the hour only for a `kid` the kept set lacks, and never more than once a minute per issuer.

| Refusal | Code |
|---|---|
| An issuer, a name, or keys and a key set address that break their rule | `oauth.software_statement_issuer_invalid`, whose detail says the rule; `oauth.client_key_invalid` for a key; `oauth.client_jwks_uri_invalid`, `oauth.client_jwks_uri_forbidden` or `oauth.client_jwks_uri_unresolvable` for the address |
| An issuer the tenant already names | `oauth.software_statement_issuer_taken` |
| A twenty-first issuer | `oauth.too_many_software_statement_issuers` |
| No such issuer in this tenant | `oauth.software_statement_issuer_not_found` |

#### When a software statement is accepted

A statement is accepted only when all of these hold, checked in this order:

1. The tenant's registration allows `software_statement`. Otherwise `oauth.software_statement_unapproved`.
2. It is a JSON Web Token in compact form, three parts, at most 16 kibibytes, whose header and claims are JSON objects, and whose `iss` is text. Otherwise `oauth.software_statement_invalid`.
3. Its `iss` is an issuer the tenant names. Otherwise `oauth.software_statement_unapproved`.
4. Its header names `RS256`, `PS256` or `ES256`; `none`, or any other, is refused. Its signature verifies with the one key of the issuer the header chooses: the one its `kid` names or, without a `kid`, the only key that fits the algorithm, as for [a client's assertion](#checking-a-client-assertion). Otherwise `oauth.software_statement_invalid`.
5. Its `exp`, when it has one, has not passed, and its `nbf` and `iat`, when it has them, are not in the future, each with an allowance of 60 seconds; each is a whole number of seconds since 1970. Otherwise `oauth.software_statement_invalid`. A statement need not carry `exp`.

`oauth.software_statement_invalid` carries a detail that says which rule the statement broke; `oauth.software_statement_unapproved` says only that the tenant does not accept it, whether the way is not allowed or the issuer is not named.

#### What a statement says

Once accepted, every claim of the statement takes the place of the member of the same name in the body, and a member the statement does not name stays as the body gives it. The statement's own claims, `iss`, `aud`, `exp`, `nbf`, `iat` and `jti`, replace nothing, and a `software_statement` inside it is not read. What results is read as any registration's members are ([what a registration may name](#what-a-registration-may-name)): checked by the rules of every client, then by the policy, so a statement never lets a registration name what the policy does not allow. A claim that is not a member Hodor keeps is ignored, as in the body. The statement itself is not kept.

### The registration endpoint

Issue-133. A client registers itself with `POST {issuer}/oauth2/register` ([RFC 7591](https://www.rfc-editor.org/rfc/rfc7591), [OpenID Connect Dynamic Client Registration](https://openid.net/specs/openid-connect-registration-1_0.html)), sending its metadata as a JSON object, and gets a client of the tenant's application of registered clients. What it may send and what Hodor does with it are [Decision 0080](../../decisions/0080-the-registration-endpoint.md).

#### What a registration sends

- The body is one JSON object of members, with `Content-Type: application/json`, at most 64 kibibytes as for every request. A member whose value is `null` is taken as left out.
- `Authorization: Bearer` with an [initial access token](#initial-access-tokens), where the tenant allows registrations by token. A request that carries one is allowed by it or by nothing ([the ways](#the-ways-a-registration-is-allowed)); a request without one is allowed only by a [software statement](#software-statements), or where registration is open.
- `software_statement`, a member of the body holding a [software statement](#software-statements), where the tenant allows them. A value that is not text is refused with `oauth.client_metadata_invalid`; an empty text is taken as left out.

#### What a registration may name

Every member Hodor supports becomes a setting of the client, checked by the rules every client is checked by ([what a client may be](#what-a-client-may-be)), as an administrator's change is, and then by [the registration policy](#the-registration-policy). A member left out takes the default of the specification that defines it, which is not always Hodor's own default for a client an administrator makes.

| Member | Becomes | Unless given |
|---|---|---|
| `redirect_uris` | Its [redirect addresses](#redirect-addresses), by their rules; at least one for a client with `authorization_code`, and none for one without it | None |
| `post_logout_redirect_uris` | Its post-logout redirect addresses | None |
| `grant_types` | Its grants, among those the policy allows: `authorization_code`, with `refresh_token` besides if the policy allows it. `implicit`, which OpenID Connect Registration names for a client of `id_token`, is read as `authorization_code`, the grant that lets a client send people to the authorization endpoint ([Decision 0072](../../decisions/0072-the-state-hash-and-the-response-types-of-a-client.md)). `urn:openid:params:grant-type:ciba`, where the policy allows it, for a confidential client: [backchannel authentication](#which-clients) | `authorization_code` |
| `response_types` | Its [response types](#response-types-of-a-client), by their rules: `code`, `id_token`, `code id_token` and `none`, only with `authorization_code`; each one the policy allows. A type that returns an access token is refused with `oauth.client_response_types_invalid`, answered `invalid_client_metadata`: it needs [an administrator's mark](#the-mark-for-access-tokens-through-the-browser), which a registered client never has ([Decision 0083](../../decisions/0083-the-mark-for-access-tokens-through-the-browser.md)) | `code` |
| `application_type` | Its application type, `web` or `native`. A `web` client's redirect addresses are all HTTPS | `web` |
| `client_name` | Its name, by the rule of names: 1 to 100 characters, without control characters | `Registered client` |
| `client_uri`, `logo_uri`, `policy_uri`, `tos_uri` | Its [addresses a person is shown](#addresses-a-person-is-shown) | None |
| `token_endpoint_auth_method` | Its authentication method, among those the policy allows. `none` makes a public client; any other a confidential one | `client_secret_basic` |
| `token_endpoint_auth_signing_alg` | Checked, not kept: `ES256`, `RS256` or `PS256`, the algorithms a [client assertion](#checking-a-client-assertion) may be signed with, and only with `private_key_jwt` | — |
| `jwks` | Its [keys](#keys), as `{"keys": […]}`, each checked as an administrator adds one: at most 5, each `kid` once, for `private_key_jwt`, which needs it or `jwks_uri`. With any other method only the keys of `use` `enc` are kept, for [encrypted answers](#encrypted-answers), and the others are ignored and left out of the answer: Hodor reads such a client's keys only to encrypt to it ([Decision 0084](../../decisions/0084-managing-a-registration.md#keys-of-a-client-that-does-not-sign-with-them-are-ignored), [Decision 0096](../../decisions/0096-json-web-encryption-as-built.md)). A key without a `kid` is kept by its JSON Web Key thumbprint (RFC 7638), and left without one as it was given, so that it checks what names no `kid` ([Decision 0091](../../decisions/0091-registered-keys-without-a-kid-and-request-object-addresses-with-a-hash.md)) | None |
| `jwks_uri` | Its [key set address](#keys-at-the-clients-address), checked by the guarded outbound client's destination check; nothing is fetched when the client registers. For a confidential client, never together with `jwks`, as RFC 7591 says | None |
| `scope` | The scopes it may ask for, separated by spaces | Every scope the policy allows |
| `subject_type` | Its [subject type](#subject-types) | `public` |
| `sector_identifier_uri` | Its [sector identifier address](#the-sector-identifier-address), checked and fetched through the guarded outbound client; its document must list every redirect address | None |
| `request_uris` | Its [request object addresses](#request-object-addresses), each kept without its fragment, which a request names again and Hodor does not read ([Decision 0091](../../decisions/0091-registered-keys-without-a-kid-and-request-object-addresses-with-a-hash.md)); each checked by the guarded outbound client's destination check | None |
| `require_pushed_authorization_requests` | Whether every request of it must be [pushed](#pushed-authorization-requests) first (RFC 9126, section 6) | `false` |
| `id_token_encrypted_response_alg`, `id_token_encrypted_response_enc`, `userinfo_encrypted_response_alg`, `userinfo_encrypted_response_enc`, `authorization_encrypted_response_alg`, `authorization_encrypted_response_enc`, `introspection_encrypted_response_alg`, `introspection_encrypted_response_enc` | Its [encrypted answers](#encrypted-answers), by their rules: a key to encrypt to among its `jwks`, or a `jwks_uri` | None, and `A128CBC-HS256` for an `_enc` whose `_alg` is given |
| `request_object_encryption_alg`, `request_object_encryption_enc` | How it [encrypts its request objects](#encrypted-request-objects): `RSA-OAEP-256` or `ECDH-ES`, and one of the four content encryptions | None, and `A128CBC-HS256` for `_enc` when `_alg` is given |
| `id_token_signed_response_alg` | Its ID token algorithm | `RS256`, the default of OpenID Connect Registration, where an administrator's client gets `ES256` |
| `userinfo_signed_response_alg` | Its UserInfo algorithm | None: UserInfo answers in JSON |
| `authorization_signed_response_alg` | Its authorization response algorithm, for [signed answers](#signed-answers): `ES256`, `RS256`, `PS256` or `EdDSA`, never `none` | `RS256`, the default of JARM, where an administrator's client gets `ES256` |
| `introspection_signed_response_alg` | Its [introspection algorithm](#signed-introspection-answers): `ES256`, `RS256`, `PS256` or `EdDSA`, never `none` | `RS256`, the default of RFC 9701, where an administrator's client gets `ES256` |
| `request_object_signing_alg` | Its [request object algorithm](#request-objects) | None chosen |
| `default_max_age`, `default_acr_values`, `require_auth_time` | Its [defaults for a sign-in](#defaults-for-a-sign-in) | None, none, `false` |
| `backchannel_logout_uri`, `backchannel_logout_session_required` | Its [back-channel logout address](#the-back-channel-logout-address), checked through the guarded outbound client, and whether it needs `sid` | None, `false` |
| `frontchannel_logout_uri`, `frontchannel_logout_session_required` | Its [front-channel logout address](#the-front-channel-logout-address), checked by the rules of every client, on the site of one of its redirect addresses, and bounded by the policy's hosts as every address of a registration is; and whether it needs `iss` and `sid` | None, `false` |
| `allowed_origins` | Its [allowed origins](#allowed-origins), a JSON array of strings, each bounded by the policy's hosts as every address of a registration is. Not a member of RFC 7591 or OpenID Connect Registration; a client that does not send it has none | None |
| `tls_client_certificate_bound_access_tokens` | Whether its access tokens are [bound to its certificate](#certificate-bound-access-tokens) | `false` |
| `initiate_login_uri` | Its [login initiation address](#the-login-initiation-address), an HTTPS address that Hodor never calls | None |
| `dpop_bound_access_tokens` | Whether every token request of the client must come with a [DPoP](#dpop) proof | `false` |
| `backchannel_token_delivery_mode` | Its [backchannel token delivery mode](#which-clients): `poll`, `ping` or `push`, with the backchannel authentication grant only; `push` never for a client whose tokens are bound. Refused otherwise with `oauth.client_backchannel_authentication_invalid`, answered `invalid_client_metadata` | `poll` with the grant, none without it |
| `backchannel_client_notification_endpoint` | Its [notification endpoint](#the-notification-endpoint), required with `ping` or `push` and refused otherwise, checked through the guarded outbound client's destination check, and bounded by the policy's hosts as every address of a registration is | None |
| `backchannel_authentication_request_signing_alg` | Its [backchannel authentication request signing algorithm](#signed-requests), `ES256`, `RS256` or `PS256`, with the grant only | None |
| `backchannel_user_code_parameter` | Checked, not kept: only `false` is accepted, since Hodor offers no user code; `true` is refused with `oauth.client_backchannel_authentication_invalid`. Answered as `false` to a client with the grant | `false` |

A member of the wrong kind, such as a text where a list of texts is expected, is refused with `oauth.client_metadata_invalid`, whose detail names the member.

**What a registration never sets**, whatever it sends: a principal, a workload's identity, exchange rules, first party, and PKCE, which a registered client uses unless it is confidential and the tenant's policy says [confidential clients go without](#the-registration-policy) ([Decision 0089](../../decisions/0089-confidential-clients-registered-without-pkce.md)). Its token policy is the default one ([token policy](#token-policy)).

**Ignored**, and left out of the answer, so that the client sees they were not kept: `contacts`, `software_id`, `software_version`, every member written with a language tag such as `client_name#ja`, and every member Hodor does not know.

#### What a registration goes through

In this order; the first step that refuses decides the answer, and nothing is stored or spent:

1. **The request is admitted, without spending anything**, in a unit of work that is never committed: registration is on in the tenant of the address, and the initial access token presented is good there, or none is presented and the body carries a software statement where the tenant allows them, or none is presented and the tenant is open ([the ways](#the-ways-a-registration-is-allowed)); a statement where the tenant does not allow them is refused here; and the address the request comes from has registered fewer than 10 clients in the last minute.
2. **The software statement is checked**, when the body carries one, by [the rules of a statement](#when-a-software-statement-is-accepted), its issuer's keys fetched first if they are at an address and none young enough are kept; then its claims take the place of the body's members.
3. **The members are checked** as the table above says: the client's settings by the rules of every client, a web client's redirect addresses among them, its keys one by one as an administrator adds them, then the policy, the hosts of the redirect addresses first.
4. **The addresses Hodor will call are checked**, only now that the caller is admitted: a back-channel logout address, each request object address and a key set address by the guarded outbound client's destination check, a sector identifier address checked and its document fetched, as for an administrator's client.
5. **The client is stored**, in one unit of work: the tenant's settings are locked, the two [bounds](#bounds-of-registration) counted again, the initial access token spent, the statement's issuer found again among those the tenant names, so that an issuer removed meanwhile refuses the registration, the client made in the application of registered clients, enabled, marked as registered, with its first secret if its method takes one and the hash of its [registration access token](#the-registration-access-token), and every event recorded; then committed together.

Hodor calls none of a registration's addresses for a caller it has not admitted, and at most 10 times a minute for one address. The only address it may call before the statement is checked is the key set address of the issuer the statement names, which an administrator chose, at most once a minute per issuer.

#### Bounds of registration

- **Most clients**: the application of registered clients holds fewer clients than the settings' most clients, every client of it counted, whoever made it. Otherwise `oauth.too_many_registered_clients`.
- **10 a minute per address**: at most 10 clients registered in the tenant from one address within 60 seconds, counted from the clients stored, by the SHA-256 of the address [the client address](../../api/api-spec.md#the-client-address) reads, and all requests whose address is not known counted together. Otherwise `oauth.too_many_registrations`, with a wait of 60 seconds.

Both are counted under the lock of the tenant's settings, so two registrations at the same moment cannot pass a bound together, and on every instance of the server alike.

Before either, every request to the endpoint, whatever its outcome, is counted by [limits on requests](tenant.md#limits-on-requests) as the limited endpoint `registration`: per address and per tenant, and at the management of a registration per its client too. Past one of those bounds a request is answered `429` with `temporarily_unavailable` before it is read ([limits](#limits)).

#### What a registration answers

`201 Created`, with `Cache-Control: no-store`, and the client as it was kept ([RFC 7591, section 3.2.1](https://www.rfc-editor.org/rfc/rfc7591#section-3.2.1)):

```json
{
  "client_id": "0193f1d0-7c2e-7b1a-9a3e-5f6d7e8f9a0b",
  "client_id_issued_at": 1795795200,
  "client_secret": "hodor_cs_…",
  "client_secret_expires_at": 1827331200,
  "client_name": "Partner portal",
  "application_type": "web",
  "redirect_uris": ["https://portal.partner.example/callback"],
  "grant_types": ["authorization_code"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "client_secret_basic",
  "scope": "openid profile email",
  "subject_type": "public",
  "id_token_signed_response_alg": "RS256",
  "require_auth_time": false,
  "backchannel_logout_session_required": false,
  "tls_client_certificate_bound_access_tokens": false,
  "logo_uri": "https://portal.partner.example/logo.png",
  "initiate_login_uri": "https://portal.partner.example/start",
  "registration_access_token": "hodor_rat_…",
  "registration_client_uri": "https://id.example.com/tenants/acme/oauth2/register/0193f1d0-7c2e-7b1a-9a3e-5f6d7e8f9a0b"
}
```

- `client_id` is made by Hodor; `client_id_issued_at` is when, in seconds since 1970.
- `client_secret`, for a client whose method takes one, is its first [secret](#secrets), shown here once and kept as a hash; `client_secret_expires_at` is when it expires, a year later, as every first secret.
- Every member that was kept is given back as it was kept; one without a value, or an empty list, is left out. `grant_types` gives `authorization_code` for a registration that named `implicit`.
- `registration_access_token` is the client's [registration access token](#the-registration-access-token), shown here once and kept as a hash, and `registration_client_uri` the address where it [manages its registration](#managing-a-registration), `{issuer}/oauth2/register/{client_id}`.

#### Refusals

Every refusal is a JSON object with `error` and `error_description` ([RFC 7591, section 3.2.2](https://www.rfc-editor.org/rfc/rfc7591#section-3.2.2)), and `Cache-Control: no-store`. The description is the message of the refusal, followed by its detail, which names the member or the value; it never says what an address resolved to.

| Situation | Status | `error` |
|---|---|---|
| Registration is off in the tenant (`oauth.client_registration_off`) | `404`, the same answer as an address that does not exist, `route.not_found` | — |
| No initial access token, where registration is not open (`oauth.initial_access_token_required`) | `401`, with `WWW-Authenticate: Bearer realm="{issuer}"` | `invalid_token` |
| An initial access token that is not good in the tenant, whatever the reason, or an `Authorization` header that is not a bearer token (`oauth.initial_access_token_invalid`) | `401`, with `WWW-Authenticate: Bearer realm="{issuer}", error="invalid_token"` | `invalid_token` |
| 10 clients registered from the address in the last minute (`oauth.too_many_registrations`) | `429`, with `Retry-After: 60` | `temporarily_unavailable` |
| The body is not a JSON object, a member is of the wrong kind, a member is refused, or a member breaks a rule of every client or of the policy | `400` | `invalid_client_metadata` |
| A redirect address breaks [their rules](#redirect-addresses) (`oauth.client_redirect_uri_invalid`), a web client names one that is not HTTPS (`oauth.client_application_type_invalid`), or the policy does not list its host (`oauth.registration_redirect_host_not_allowed`) | `400` | `invalid_redirect_uri` |
| A software statement where the tenant does not allow them, or whose issuer the tenant does not name (`oauth.software_statement_unapproved`) | `400` | `unapproved_software_statement` |
| A software statement that breaks [a rule of a statement](#when-a-software-statement-is-accepted): malformed, unsigned or signed with an algorithm that is not accepted, a signature that does not verify, past its `exp` or before its `nbf` or `iat` (`oauth.software_statement_invalid`) | `400` | `invalid_software_statement` |
| The application of registered clients holds as many clients as it may (`oauth.too_many_registered_clients`) | `403` | `access_denied` |
| The tenant's settings named another application while the registration was checked (`oauth.client_registration_modified_concurrently`) | `409` | `temporarily_unavailable` |

The policy's codes, `oauth.registration_grant_not_allowed` and the others of [the registration policy](#the-registration-policy), are answered `invalid_client_metadata`; a redirect address whose host the policy does not list is checked before the other addresses, with a code of its own, `oauth.registration_redirect_host_not_allowed`, so that it is answered `invalid_redirect_uri` as RFC 7591 asks.

#### A registered client

A registered client is a client like any other at every endpoint: it signs people in, proves who it is with its secret or its keys, and an administrator sees it among the clients of the application of registered clients, disables it, rotates its secret or changes it. Two things differ, and never change:

- **It is never first party.** Its person is asked for [consent](#consent) whatever its application says, even if the application is made first party afterwards.
- **It says who it is in its own words** on the consent page: its name, its logo and its links ([what the page shows](#what-the-page-shows)), with a sentence saying the tenant has not checked them.

It also manages its registration itself, with its registration access token, as the next section says; an administrator never removes it, and disables it to stop it.

### Managing a registration

Issue-134. A registered client reads, changes and removes its registration at its `registration_client_uri`, `{issuer}/oauth2/register/{client_id}` ([RFC 7592](https://www.rfc-editor.org/rfc/rfc7592), [OpenID Connect Dynamic Client Registration, section 4](https://openid.net/specs/openid-connect-registration-1_0.html#ClientConfigurationEndpoint)), proving who it is with its registration access token. The choices are [Decision 0084](../../decisions/0084-managing-a-registration.md).

#### The registration access token

| Property | Rule |
|---|---|
| Shape | The text `hodor_rat_` followed by 64 lowercase hexadecimal characters: 32 random bytes from the operating system. Secret scanning tools recognize it by the pattern `hodor_rat_[0-9a-f]{64}` ([recognizing a key](credential.md#recognizing-a-key)) |
| Storage | Only the SHA-256 of the token, on the client. The token is given in the answer of the registration and in the answer of every change, and never otherwise |
| Lifetime | None: it works until the client changes or is removed, as RFC 7592 says it should, so that a client is never locked out of its registration |
| Replaced | At every change, even one that changes nothing else; the old token is refused from the moment the change is stored. A read replaces nothing |
| Good for | Its own registration only, at its own address. It is not an access token of any other endpoint, and no other token is good here |

A token is accepted only when all of these hold, and refused in one way otherwise, `401` with `invalid_token` and `oauth.registration_access_token_invalid`, whatever the reason:

- registration is on in the tenant of the address; otherwise the address answers `404`, as the registration endpoint does, and turning registration on again makes each token work again;
- the client of the address is one of the tenant's, registered itself, and holds a token. A client of another tenant is not known here, a client an administrator made has no token, and neither has a client registered before Issue-134;
- the value has the shape of a token, and its hash is the one the client holds, compared in time that does not depend on where they differ. A value without the shape is compared with nothing.

A request without `Authorization: Bearer` is refused with `401` and `oauth.registration_access_token_required`. The client's status does not matter: a client an administrator disabled may still read, change and remove its registration, and a change does not enable it.

#### Reading

`GET` answers `200`, with `Cache-Control: no-store`, the client as the registration endpoint [answers it](#what-a-registration-answers): every member kept, `registration_client_uri`, and as `registration_access_token` the token the request was sent with, which is the current one, as RFC 7592 asks. It carries no `client_secret`, which Hodor keeps only as a hash. A read changes nothing and is not recorded.

#### Changing

`PUT`, with the client's metadata as a JSON object, as a registration sends it. The members replace those of the client: a member left out takes the default of its specification, as at the registration, since RFC 7592 says that a member left out is removed.

1. **The request is admitted**: registration is on, and the token is good, as above. Nothing is read, checked or called before.
2. **The body is read** as a registration's is ([what a registration may name](#what-a-registration-may-name)), and also: `client_id` must be the client's own, or the change is refused with `oauth.registration_client_id_mismatch`; a `client_secret`, if sent, must be a secret of the client that works, or `oauth.registration_client_secret_mismatch`; `registration_access_token`, `registration_client_uri`, `client_id_issued_at` and `client_secret_expires_at` are ignored. A software statement is refused, as at the registration.
3. **The members are checked** as an administrator's change of the client is ([what a client may be](#what-a-client-may-be)): the type never changes, so a confidential client cannot name `none`, nor a public one another method; the keys sent replace the client's, each checked as an administrator adds one; then the tenant's [registration policy](#the-registration-policy) in force, the hosts of the redirect addresses first. What a registration never sets, the token policy, PKCE, a principal, exchange rules and a workload's identity, stays as it is: an administrator's choice of them is not undone by the client, nor is what [the policy](#the-registration-policy) gave the client when it registered.
4. **The addresses Hodor will call are checked** only when they are new or changed, as for an administrator's change: a back-channel logout address, a request object address and a key set address by the guarded outbound client's destination check, and the sector identifier document fetched again when its address, the redirect addresses or the subject type changed.
5. **The change is stored**, in one unit of work that locks the client's row, compares the token again, and checks that registration is still on and that nobody else changed the client since step 1; then the client is stored with the hash of a new token, and committed with its events.

The answer is `200`, with `Cache-Control: no-store`, the client as a read answers it, and the new token as `registration_access_token`. A client that moves to a method that takes a secret, and holds none that works, is given its first secret, shown in this answer once with `client_secret_expires_at`; a client that moves away from a secret method loses its secrets, and one that moves away from `private_key_jwt` its keys, as any client does.

A change is not a registration: it counts toward neither [bound of registration](#bounds-of-registration).

**Two changes at once with one token.** The second waits for the lock of the client's row, then finds the token replaced, and is refused as an old token, `401` with `invalid_token`: exactly one change is stored, and the client learns that the token it sent is spent. A change by an administrator between steps 1 and 5 refuses the client's with `409` and `oauth.client_modified_concurrently`, and the client sends it again.

#### Removing

`DELETE` removes the registration, and answers `204` with `Cache-Control: no-store`. The client is deleted, and with it, by the cascades of the database, every row that names it ([storage](#oauthclient)): its secrets and keys, its authorization requests, grants and codes, its refresh token families, the records of its access tokens, the consents given to it and their history, its claim mappers and its logout deliveries. Its `client_id`, its secrets and its registration access token stop working at once, everywhere: an access token issued to it is no longer [in force](#the-register-of-access-tokens), and a resource server that checks tokens by itself accepts one until it expires. It leaves its application, and the count of [registrations of its address](#bounds-of-registration). Removing a client that is already gone is answered as an unknown client, `401`.

Only the client removes itself: an administrator disables a client, and removes none.

#### Refusals of managing

Every refusal is a JSON object with `error` and `error_description`, with `Cache-Control: no-store`, as at the registration endpoint ([refusals](#refusals)).

| Situation | Status | `error` |
|---|---|---|
| Registration is off in the tenant (`oauth.client_registration_off`) | `404`, the same answer as an address that does not exist, `route.not_found` | — |
| No `Authorization: Bearer` (`oauth.registration_access_token_required`) | `401`, with `WWW-Authenticate: Bearer realm="{issuer}"` | `invalid_token` |
| A token that is not good for this registration, whatever the reason: old, another client's, of another tenant, without the shape of one, or a client that is unknown, removed, made by an administrator or registered before Issue-134 (`oauth.registration_access_token_invalid`) | `401`, with `WWW-Authenticate: Bearer realm="{issuer}", error="invalid_token"` | `invalid_token` |
| A change whose body is not a JSON object, names another `client_id` or a secret the client does not hold, or whose members break a rule of every client or of the policy | `400` | `invalid_client_metadata`, or `invalid_redirect_uri` for a redirect address, as at the registration endpoint |
| A software statement in a change (`oauth.software_statement_unapproved`) | `400` | `unapproved_software_statement` |
| An administrator changed the client while the change was checked (`oauth.client_modified_concurrently`) | `409` | `temporarily_unavailable` |
| Another method than `GET`, `PUT` or `DELETE` | `405`, with `Allow` | — |

### Operations

| Use case | What it does |
|---|---|
| Read the settings | The settings in force, the defaults when none were set |
| Replace the settings | Checks them all at once against the rules above, and the application through the application store, then stores them |
| Make an initial access token | Checks the name, the lifetime and the registrations, that registration is on and allows tokens, and that the tenant holds fewer than 100 active ones; returns the token once |
| Revoke an initial access token | Ends it at once |
| Read and list initial access tokens | One token, or every token of the tenant, newest first; never the token or its hash |
| Name an issuer of software statements | Checks the issuer, the name, and the keys or the key set address, the address for a public destination too, that the tenant does not name it already, and names fewer than 20; records it |
| Remove an issuer | Removes it at once; its statements are refused from then on |
| Read and list issuers | One issuer, or every issuer of the tenant, newest first, with its keys or its address |
| Check a software statement | For the registration endpoint: [the rules of a statement](#when-a-software-statement-is-accepted), with the keys of the issuer it names; answers the issuer and the statement's claims |
| Admit a registration | For the registration endpoint: inside its unit of work, accepts the token presented, a statement already checked whose issuer the tenant still names, or open registration, as [the ways](#the-ways-a-registration-is-allowed) say, and answers the settings and how the registration was allowed. Asked once more beforehand without spending, to know the caller may register before any address is called |
| Register a client | [The registration endpoint](#the-registration-endpoint): reads the members, checks them as a client's settings and against the policy, checks the addresses Hodor will call, and stores the client under the bounds, returning it with its first secret and its registration access token once |
| Read a registration | [Managing a registration](#managing-a-registration): admits the token, and answers the client with the token it was sent |
| Change a registration | Admits the token, reads and checks the members as a registration's and as an administrator's change, checks the addresses Hodor will call that are new, and stores the client with a new token under a lock of its row |
| Remove a registration | Admits the token, and deletes the client with everything that names it |

Administrators reach them through [the administration interface](../../api/admin-api.md#client-registration), under `/client-registration`, with the permissions of applications, `applications:read` and `applications:write`: a token lets its holder make clients, so making one is as much as making a client. They reach them through `hodor-cli client-registration` too:

| Command | What it does |
|---|---|
| `hodor-cli client-registration show --tenant acme` | One fact a line: `on` or `off`, the application, the ways, most clients, and each limit of the policy |
| `hodor-cli client-registration on --tenant acme --application … [--way initial_access_token] [--most-clients 100] [--grant …] [--response-type …] [--scope …] [--method …] [--subject-type …] [--host …]` | Turns registration on with these settings. `--way`, `--grant`, `--response-type`, `--scope`, `--method`, `--subject-type` and `--host` are given once per value; one that is left out takes its default, and without `--host` any host is allowed. Prints what `show` prints |
| `hodor-cli client-registration off --tenant acme` | Turns registration off, keeping the settings and the tokens |
| `hodor-cli client-registration token add --tenant acme --name … [--hours 168] [--registrations 1]` | Makes an initial access token and prints `token <id>`, then `initial-access-token <token>`, once, and when it expires |
| `hodor-cli client-registration token list --tenant acme` | One line per token: identifier, status, registrations used and allowed, when it expires, hint, name |
| `hodor-cli client-registration token revoke --tenant acme --id …` | Revokes a token and prints `revoked <id>` |
| `hodor-cli client-registration issuer add --tenant acme --issuer … --name … (--key '<JSON Web Key>' … \| --jwks-uri …)` | Names an issuer of software statements, with its keys, `--key` once per key, or its key set address, and prints `issuer <id>` |
| `hodor-cli client-registration issuer list --tenant acme` | One line per issuer: identifier, issuer, how many keys or its key set address, name |
| `hodor-cli client-registration issuer remove --tenant acme --id …` | Removes an issuer and prints `removed <id>` |

| Refusal | Code |
|---|---|
| The application is missing while registration is on, not one of the tenant's, or first party | `oauth.client_registration_application_invalid` |
| No way while registration is on | `oauth.client_registration_ways_invalid` |
| Most clients outside 1 to 1000 | `oauth.client_registration_most_clients_invalid` |
| A limit of the policy breaks its rule | `oauth.client_registration_policy_invalid` |
| Someone else changed the settings at the same moment | `oauth.client_registration_modified_concurrently` |
| Making a token while registration is off, or does not allow tokens | `oauth.client_registration_off`, `oauth.initial_access_tokens_not_allowed` |
| A token's name, lifetime or registrations break their rule | `oauth.initial_access_token_name_invalid`, `oauth.initial_access_token_lifetime_invalid`, `oauth.initial_access_token_registrations_invalid` |
| A hundred and first active token | `oauth.too_many_initial_access_tokens` |
| No such token in this tenant | `oauth.initial_access_token_not_found` |
| An issuer of software statements that breaks a rule, one named already, a twenty-first, or none such | As [the issuers a tenant trusts](#the-issuers-a-tenant-trusts) says |

### Events

| Event type | When |
|---|---|
| `oauth.client_registration_changed` | The settings were replaced. Carries whether registration is on, the application, the ways, most clients and the policy |
| `oauth.initial_access_token_issued` | A token was made. Carries its identifier, its name, how many registrations it allows and when it expires; never the token or its hash |
| `oauth.initial_access_token_revoked` | A token was revoked. Carries its identifier |
| `oauth.initial_access_token_used` | A token allowed a registration. Carries its identifier and how many registrations it has allowed; recorded in the unit of work of the registration |
| `oauth.client_registered` | A client registered itself. Carries the client, its application, the way that allowed it, `initial_access_token`, `software_statement` or `open`, the token's identifier when a token did, and the identifier of the statement's issuer whenever a statement was accepted; never the secret, the registration access token, the statement or the address. Recorded with the `oauth.client_created` and `oauth.client_secret_issued` of every new client |
| `oauth.registered_client_changed` | A registered client changed its registration, and its registration access token was replaced. Carries the client and its application; never a token. Recorded with the `oauth.client_changed`, `oauth.client_key_added`, `oauth.client_key_removed`, `oauth.client_secret_issued` and `oauth.client_secret_revoked` the change makes |
| `oauth.registered_client_removed` | A registered client removed its registration, and was deleted. Carries the client and its application, which the audit log keeps after the client is gone |
| `oauth.software_statement_issuer_added` | An issuer of software statements was named. Carries its identifier, the issuer, its name, and how many keys it was given or its key set address |
| `oauth.software_statement_issuer_removed` | An issuer was removed. Carries its identifier and the issuer |

### Ports

| Port | Purpose |
|---|---|
| `ClientRegistrationStore` | Store and load the settings of the tenant, with optimistic locking; lock them in the unit of work of a registration |
| `ClientStore` | Store a registered client; count the clients of an application, and the clients registered from an address since a moment; say whether any client of the tenant is held to a security profile; load a client under a lock of its row, for a change of its registration, and delete a client |
| `DestinationCheck`, `HttpClient` | The guarded outbound client, for the back-channel logout and sector identifier addresses of a registration, as for any client |
| `InitialAccessTokenStore` | Store, change and load initial access tokens; find one by its hash under a lock of its row, in the unit of work of a registration; count the active ones |
| `SoftwareStatementIssuerStore` | Store, load, list, count and remove the issuers a tenant trusts; find one by its `iss` |
| `SignatureVerifier`, `ClientKeySets` | The kernel's signature checking, and the keys at an issuer's key set address, kept as a client's are |
| `ApplicationStore` | The application the settings name |
| `Digest`, `RandomSource` | The hash and the random bytes of a token, from the kernel |

### Storage

`oauth.client_registration` holds one row per tenant that set its settings: `tenant_id` (the primary key), `enabled`, `application_id`, referenced with the tenant so that only an application of the tenant can be named, `ways` (`text[]`), `max_clients`, `policy` (`jsonb`, the limits as the administration interface writes them, `hosts` `null` for any host), `created_at`, `updated_at` and `version`. Check constraints keep the ways among the three, at most three of them, an application and at least one way while registration is on, most clients to 1 to 1000, and the policy an object. It is a tenant table under row-level security (migration 0118).

`oauth.initial_access_token` holds `tenant_id`, `id` (the key, with the tenant), `token_hash` (32 bytes, unique in the tenant), `hint`, `name`, `max_registrations`, `registrations`, `created_at`, `expires_at`, `last_used_at` and `revoked_at`. Check constraints keep the hash to 32 bytes, the hint to four hexadecimal characters, the name to 1 to 100 characters, the registrations allowed to 1 to 1000 and those used between 0 and them, and a lifetime of one hour to 90 days. It is a tenant table under row-level security (migration 0118). A token is looked up by tenant and hash together, so a token presented to another tenant finds nothing.

`oauth.software_statement_issuer` holds `tenant_id`, `id` (the key, with the tenant), `issuer` (unique in the tenant), `name`, `keys` (`jsonb`, a list of the issuer's public keys as JSON Web Keys, empty when it has an address), `jwks_uri` and `created_at`. Check constraints keep the issuer to 1 to 2000 characters, the name to 1 to 100, the keys a list of at most 5, and exactly one of keys and an address. It is a tenant table under row-level security (migration 0127). An issuer is looked up by tenant and `iss` together, so a statement presented to another tenant finds nothing.

A registered client is a row of `oauth.client`, with `registered` true and `registered_from` the hash of its address, and its application type and addresses a person is shown in columns of their own (migration 0123, [`oauth.client`](#oauthclient)); its login initiation address and the hash of its registration access token are columns of the same row (migration 0126). Removing a registration deletes the row, and the rows of every table that references it go with it, by `ON DELETE CASCADE`.

## Client-initiated backchannel authentication

Issue-154. A client with no browser, a call centre or a shop's terminal, asks Hodor to have a person approve a sign-in on a device of theirs, and gets the person's tokens without ever seeing the person's browser ([OpenID Connect Client-Initiated Backchannel Authentication Flow - Core 1.0](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html), "the specification" in this section). How the person is reached and how the modes work is [Decision 0054](../../decisions/0054-backchannel-authentication.md); what Issue-154 builds of it, and how, is [Decision 0095](../../decisions/0095-backchannel-authentication-as-built-first.md).

Issue-154 builds the request and the **poll** mode: the client posts its request to the backchannel authentication endpoint and polls the token endpoint until the person has answered. Issue-155 reaches the person and records their answer, on the account page, by email and through the tenant's authentication device service ([approving and denying](#approving-and-denying), [Decision 0100](../../decisions/0100-approving-a-backchannel-authentication-request.md)). Issue-156 builds the **ping** mode, in which Hodor tells the client that the person answered and the client then asks the token endpoint, and the **push** mode, in which Hodor sends the client its tokens ([ping and push](#ping-and-push), [Decision 0101](../../decisions/0101-ping-and-push-notifications-from-the-worker.md)). Issue-157 holds a client to [FAPI-CIBA](#fapi-ciba), the security profile of backchannel authentication ([Decision 0104](../../decisions/0104-fapi-ciba-as-a-profile-of-a-client.md)).

### Whether a tenant offers it

A tenant offers backchannel authentication only once it turns it on with its [backchannel authentication policy](tenant.md#backchannel-authentication-policy), off by default. While it is off:

- the backchannel authentication endpoint answers `404`, as an address that does not exist does, as the registration endpoint does while registration is off;
- the token endpoint answers the grant `urn:openid:params:grant-type:ciba` with `unsupported_grant_type`, as a grant it does not know, before the client is authenticated;
- discovery names neither the endpoint nor the grant ([discovery](#discovery));
- clients may still be given the grant and its settings, so that a tenant can prepare them before turning it on; a request that is waiting when the tenant turns it off can no longer be polled.

The policy also says how long a request lives at most, 120 seconds unless the tenant sets 10 to 600, and how long a client waits between two polls, 5 seconds unless the tenant sets 5 to 60.

### Which clients

A client asks for backchannel authentication with the grant **`urn:openid:params:grant-type:ciba`**, which the specification names (section 4). Only a confidential client, without a principal, may have it ([what a client may be](#what-a-client-may-be)). Four settings of the specification (section 4) go with it:

| Setting | Rule |
|---|---|
| Backchannel token delivery mode | Its `backchannel_token_delivery_mode`: `poll`, `ping` or `push`. A client with the grant has one, `poll` unless chosen; a client without it has none. `push` is refused for a client whose access tokens are bound to its certificate or to [DPoP](#dpop): its tokens are bound to what it presents at the token endpoint, and pushed tokens are issued without its request. Another name, or a mode without the grant, is refused with `oauth.client_backchannel_authentication_invalid` |
| Backchannel client notification endpoint | Its `backchannel_client_notification_endpoint`: required with `ping` and `push`, refused with `poll` and without the grant, `oauth.client_backchannel_authentication_invalid` either way; checked as [the notification endpoint](#the-notification-endpoint) says |
| Backchannel authentication request signing algorithm | Its `backchannel_authentication_request_signing_alg`: `ES256`, `RS256` or `PS256`, or none. With one, every request of the client must be [signed](#signed-requests) with it; without one, a request may be signed with any of the three, or not signed. Only a client with the grant has one. `none` and every other name are refused with `oauth.client_backchannel_authentication_invalid`: a signed request is never unsigned (section 7.1.1) |
| User code | Its `backchannel_user_code_parameter`: always `false`. Hodor offers no user code; a registration that asks for one is refused, and the administration interface has no field for it |

A client is checked against these rules whenever it is saved, by the administration interface, the command-line tool or [a registration](#what-a-registration-may-name), and they are kept by the database too.

**Security profiles.** A client held to any security profile may not have the `push` mode, a rule of each profile checked before its grants ([Decision 0101](../../decisions/0101-ping-and-push-notifications-from-the-worker.md#which-clients-may-push)): refused with `oauth.client_security_profile_unkept`, the detail naming push. A client held to the [FAPI 2.0 Security Profile](#security-profiles) or to [FAPI 1.0 Advanced](#fapi-10-advanced) may not have the grant at all: each profile's grants are `authorization_code`, `refresh_token` and `client_credentials`, and neither defines backchannel authentication. A client that would have both is refused with `oauth.client_security_profile_unkept` ([Decision 0095](../../decisions/0095-backchannel-authentication-as-built-first.md#security-profiles)). Backchannel authentication under a profile is [FAPI-CIBA](#fapi-ciba), `fapi_ciba`, a profile of its own: the grant, `poll` or `ping`, every request signed with `PS256` or `ES256` and written for an hour at most, and tokens bound to the client's certificate ([Decision 0104](../../decisions/0104-fapi-ciba-as-a-profile-of-a-client.md)).

### The backchannel authentication endpoint

The endpoint is at `/tenants/{slug}/oauth2/bc-authorize` and answers `POST` with a form (`application/x-www-form-urlencoded`) only; any other method is answered `405`, and a body that is not a form is `invalid_request`. A parameter given more than once is `invalid_request`, but for `resource`.

**The client proves who it is** exactly as at [the token endpoint](#how-a-client-proves-who-it-is), with the same checks and `invalid_client` with status `401`. An assertion's `aud` may also be the address of this endpoint, `{issuer}/oauth2/bc-authorize`, besides the issuer and the token endpoint, as at the [pushed request endpoint](#pushed-authorization-requests). A client held to a security profile that it no longer keeps is `unauthorized_client`, as everywhere it proves who it is. `client_secret`, `client_assertion` and `client_assertion_type` prove who the client is and are not parameters of the request; `client_id`, when the form gives it, must name the client that proved who it is.

**The parameters**, read from the form, or from the [signed request](#signed-requests) when the client sends one:

| Parameter | Rule |
|---|---|
| `scope` | Required. Holds `openid`, and only scopes the client is allowed; each scope that is not one of OpenID Connect's must be defined by a resource server of the request, as at the authorization endpoint. Otherwise `invalid_scope` |
| `resource` | Optional, up to 10: the resource servers the tokens are for, as at the [authorization endpoint](#checking-the-request). An unknown one is `invalid_target` |
| `authorization_details` | Optional, from Issue-197: [the parameter](#the-parameter), a JSON array in a signed request, shown to the person with the request. Otherwise `invalid_authorization_details`, checked with `scope` and `resource` at step 6 |
| `login_hint` | The person, by an identifier as the sign-in form reads it: an email address or a username. At most 255 characters |
| `id_token_hint` | The person, by an ID token this tenant issued to this client, expired or not |
| `login_hint_token` | The person, by a signed token of an issuer the tenant trusts; see [the person the hint names](#the-person-the-hint-names) |
| `binding_message` | Optional: a message shown to the person with the request, so that they can tell it is the one the client's operator asked for. 1 to 64 characters, none of them a control character. Otherwise `invalid_binding_message` |
| `acr_values` | Optional: the levels the sign-in that approves the request must reach, as at the authorization endpoint; at most 255 printable characters, kept as given. The approval must reach the weakest level of the tenant it names ([the level of an approval](#the-level-of-an-approval)) |
| `requested_expiry` | Optional: how many seconds the client wants the request to live, a whole number from 1, as text in the form, as text or a number in a signed request. Otherwise `invalid_request`. The request lives that long, or the tenant's life of a request when it asks for more or names none |
| `user_code` | Refused with `invalid_request`: Hodor offers no user code |
| `client_notification_token` | Required of a client of the ping or push mode, and not read for one of the poll mode: the bearer token Hodor presents when it [notifies the client](#ping-and-push) of this request (section 7.1). 1 to 1024 characters in the syntax of a bearer token of [RFC 6750, section 2.1](https://www.rfc-editor.org/rfc/rfc6750#section-2.1): letters, digits and `-._~+/`, then any `=`. Otherwise `invalid_request`. Kept sealed, never logged ([what is kept for a notification](#what-is-kept-for-a-notification)) |
| `request` | The [signed request](#signed-requests); `request_uri` is `invalid_request`, as Hodor reads no request at an address here |

**Exactly one hint.** A request that names none of `login_hint`, `id_token_hint` and `login_hint_token`, or more than one, is `invalid_request`, before any hint is read (section 7.1).

**The checks**, in this order; the first that fails decides the answer:

1. The tenant's policy is on; otherwise `404`.
2. The body is a form, the parameters are given once, and the client proves who it is.
3. The client has the grant, in any mode; otherwise `unauthorized_client`.
4. The signed request, when there is one, or a client that must sign and sent none, a client of a security profile among them: `invalid_request` ([signed requests](#signed-requests)).
5. `client_id`, `user_code` and `request_uri`; `client_notification_token` for a client of the ping or push mode; then exactly one hint.
6. `scope` and `resource`; then `binding_message`, `acr_values` and `requested_expiry`.
7. Only now is the hint read, and the person it names found ([the person the hint names](#the-person-the-hint-names)).
8. The [limits per client and person](#limits-per-client-and-person): `access_denied` when too many requests wait for the person.
9. The request is stored, with the [message](#telling-the-person) to the person when the tenant sends one, and answered.

Nothing of the person is looked up for a request that fails an earlier check, so a malformed request tells nothing of who exists.

**Errors** are JSON with `error` and `error_description`, as at the token endpoint ([section 13](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#auth_error_response)), with `Cache-Control: no-store`. Status `400`, but `invalid_client` with `401` and `WWW-Authenticate` as at the token endpoint, `access_denied` with `403`, and a failure of storage with `500` and `server_error`. The reason is in Hodor's logs only.

### The person the hint names

| Hint | How the person is found |
|---|---|
| `login_hint` | Read as the sign-in form reads an identifier, through the identity context: an email address in any case, or a username |
| `id_token_hint` | Checked as the authorization endpoint checks one, [decrypted first](#an-encrypted-id_token_hint) when it is encrypted to the tenant: an ID token signed by a key the tenant publishes, its `iss` the tenant's issuer, its `aud` this client alone, its expiry not read (OpenID Connect Core, section 3.1.2.1). Its `sub` is the person's user identifier. A hint that is not such an ID token is `invalid_request`. A pairwise client's `sub` names no user Hodor can find: such a hint is answered `unknown_user_id` ([not built yet](#not-built-yet)) |
| `login_hint_token` | A JSON Web Token checked as a [software statement](#when-a-software-statement-is-accepted) is, against the issuers the tenant trusts for software statements and their keys: its `iss` an issuer the tenant names, signed with `RS256`, `PS256` or `ES256` by a key of that issuer. Its `aud` must hold the tenant's issuer, and it must carry `exp`. The person is named by `sub_id`, a subject identifier of [RFC 9493](https://www.rfc-editor.org/rfc/rfc9493) in the format `email`, `{"format": "email", "email": "…"}`, read as `login_hint` is; Hodor reads no other format, since a person has no other identifier it can find them by. A token whose `exp` has passed, allowing 60 seconds, is `expired_login_hint_token`; any other token that fails a check, or names the person in another format, is `invalid_request` |

**One answer for nobody.** A hint that names nobody of the tenant, a person who may not sign in (pending, suspended, deactivated), a workload, or a person of another tenant, is answered `unknown_user_id` alike, with the same description: the endpoint tells a client nothing it could not tell from the hint itself ([Threat-OpenID-24](../../security/threat-model.md)). A person is looked up only in the tenant of the address, under row-level security.

### Signed requests

A client may send its request as a JSON Web Token in `request`, signed with its key, as section 7.1.1 of the specification writes it; a client with a backchannel authentication request signing algorithm must. It is checked in this order, and nothing it says is used before its signature has been checked; every failure is `invalid_request`:

| Check | Refused when |
|---|---|
| Size and shape | It is larger than 16 kibibytes, is not three parts of base64url, or its header or claims are not JSON objects |
| Algorithm | The header's `alg` is not `ES256`, `RS256` or `PS256`, or is not the client's algorithm when it has one, or is one the client's security profile refuses: `RS256` for [FAPI-CIBA](#fapi-ciba). `none` and the shared-secret algorithms are refused always |
| Key and signature | As for [a request object](#request-objects): the client's keys, those kept by Hodor or at its key set address; only a client of `private_key_jwt` has any |
| `iss` | It is not the client's identifier |
| `aud` | It is missing, or does not hold the tenant's issuer |
| `exp`, `iat`, `nbf` | One is missing or not a whole number of seconds; `exp` is in the past, or `iat` or `nbf` in the future, allowing 60 seconds. For a client of a security profile, [FAPI-CIBA](#fapi-ciba): `exp` more than 60 minutes after `nbf`, or `nbf` more than 60 minutes in the past, without that allowance |
| `jti` | It is missing, is not text of 1 to 200 characters, or was seen before from this client |
| `client_id` | It is given and is not the client's identifier |
| Its parameters | It holds `request` or `request_uri`, or a value that is a list of anything but text |

**Its claims are the request.** Once checked, its claims but `iss`, `aud`, `exp`, `iat`, `nbf` and `jti` are the parameters, read as a request object's are; of the parameters outside it, only those that prove who the client is and `client_id` are read. A signed request is remembered by its `jti`, with the client's assertions, until its `exp`, so it is accepted once ([Threat-OpenID-57](../../security/threat-model.md)). A client of a security profile must sign every request, whatever its settings say in storage, and within the profile's bounds; the only profile that may have the grant is [FAPI-CIBA](#fapi-ciba) ([Threat-OpenID-80](../../security/threat-model.md)).

### The answer

Status `200`, with `Cache-Control: no-store` and `Pragma: no-cache`:

```json
{
  "auth_req_id": "q4Zx0b8mR1tYvKcJw3uE7nHsLp2aDf9gTi6oMkWzNy5",
  "expires_in": 120,
  "interval": 5
}
```

- **`auth_req_id`** is 32 random bytes from the operating system, written as base64url without padding, 43 characters. Hodor keeps only its SHA-256, as for a code; the identifier itself is stored nowhere, logged nowhere and carried by no event.
- **`expires_in`** is how many seconds the request lives: `requested_expiry`, or the tenant's life of a request when it is longer or not given.
- **`interval`** is the tenant's interval, 5 seconds unless it sets more: the client waits at least that long between two polls. A client of the push mode, which does not poll, is not given it (section 7.3).

For a client of the ping or push mode, the request also keeps its mode and, sealed, the `client_notification_token` and the `auth_req_id`, for [its notification](#ping-and-push).

### Polling the token endpoint

The client polls the token endpoint with `grant_type=urn:openid:params:grant-type:ciba` and `auth_req_id` ([section 10.1](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#token_request)). It proves who it is as for any grant, and a [DPoP](#dpop) proof or a [certificate](#certificate-bound-access-tokens) binds the tokens it gets as for any grant. The checks, in order:

1. **The grant.** The client must have the grant with the poll or the ping mode; otherwise `unauthorized_client`, a client of the push mode among them, which must not call the token endpoint with this grant (section 10.1). `auth_req_id` missing is `invalid_request`.
2. **The request** is found by the SHA-256 of `auth_req_id`, only in the tenant of the address, and **its row is locked** until the poll is answered, so that two polls of one request are answered one after the other. A value that is not Hodor's shape, an unknown request, one of another tenant and one of another client are all `invalid_grant`, alike; a request of another client is not touched.
3. **Used before**: a request whose tokens were given is `invalid_grant`.
4. **Expired**: a request past its life is `expired_token`, whatever its state.
5. **Too fast**: a poll of a request still pending that comes before the last poll plus the request's interval is `slow_down`, and the request's interval grows by 5 seconds, to 60 at most, for every later poll ([section 11](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#token_error_response)). The poll is recorded. A request the person has answered is answered at once, however soon: `slow_down` is a kind of `authorization_pending`, and a ping client asks for its tokens as soon as it is told, whenever it last asked ([Decision 0103](../../decisions/0103-what-the-fapi-plans-asked-of-hodor.md)).
6. **Pending**: `authorization_pending`. The poll is recorded.
7. **Denied**: `access_denied`, at every poll until the request expires.
8. **Approved**: the person must still be allowed to sign in, otherwise `access_denied`; then the request is marked as used, and its grant made, in the same unit of work that holds the lock, and the tokens are given **once**.

**The tokens** are those of a code ([redeeming a code for tokens](#redeeming-a-code-for-tokens)), for the person who approved, the scopes and audiences of the request, and the sign-in the approval reports: an access token, an ID token, since the scopes hold `openid`, and a refresh token for a client allowed the `refresh_token` grant, bound as a code's would be. The ID token carries no `nonce`, which a backchannel request has none of, and its `auth_time`, `acr`, `amr` and `sid` are those of the approving sign-in. The access token is recorded in [the register of access tokens](#the-register-of-access-tokens) with its grant, with `oauth.access_token_issued`. The grant records the session of the approving sign-in, so that [back-channel logout](#back-channel-logout) tells the client when it ends, and a refresh without `offline_access` lasts as long as it.

The errors are answered as every error of the token endpoint, status `400`, with `Cache-Control: no-store`.

### The states of a request

![The states of a backchannel authentication request: the endpoint accepts it as pending; the person approves or denies it; a poll or a push takes the tokens of an approved request, which becomes redeemed, and a push attempt may issue anew from redeemed; a pending, approved or denied request ends when it expires, and a redeemed one when the cleanup removes it](../../images/diagrams/oauth-backchannel-request-states.svg)

| State | A poll answers | May become |
|---|---|---|
| Pending | `authorization_pending`, or `slow_down` | Approved or denied, by the person named, before it expires |
| Approved | The tokens, once, however soon after the last poll | Redeemed, by a poll or a push attempt |
| Denied | `access_denied`, however soon after the last poll | Nothing |
| Redeemed | `invalid_grant` | Redeemed again, under a new grant, by a push attempt that finds the grant of an earlier attempt that did not reach the client ([push](#push)) |
| Any state but redeemed, past its life | `expired_token` | Nothing |

A request is answered once: an approved or denied request cannot be answered again, and an expired one cannot be answered at all. The rules are the domain's (`BackchannelRequest`), so that the account page and the operations of an authentication device service use the same transitions and the same check of the level.

### Approving and denying

Issue-155 ([Decision 0100](../../decisions/0100-approving-a-backchannel-authentication-request.md)). A request waits for one answer of the person it names, given in one of two places: on Hodor's **account page**, by the person signed in, or through the tenant's own **authentication device service**, which reaches the person outside Hodor and reports their answer through the administration interface. Both go through the use case `BackchannelAnswers`, and through the domain's two answers:

- **Approve** a pending request that has not expired, by its identifier, for the person it names, with the sign-in that approves it, once it [reaches the level](#the-level-of-an-approval) the approval demands. The request becomes approved, with `oauth.backchannel_authentication_approved`.
- **Deny** a pending request that has not expired, by its identifier, for the person it names. It becomes denied, with `oauth.backchannel_authentication_denied`. Denying demands no level.

A request that is not pending, has expired, is of another tenant or names another person is refused, with `oauth.backchannel_request_not_waiting`, and nothing changes; an unknown identifier is answered alike. A request is found by its identifier, never by `auth_req_id`, which only the client holds. An approval is also the person's consent to the scopes it shows, for that request only: it records no consent that a later request would find. Each answer of a request of the ping or push mode is [notified](#ping-and-push) to its client by the worker, from the event the answer records.

#### From the request to the tokens

1. The client posts to the backchannel authentication endpoint, with a hint naming the person. Hodor finds the person, checks the [limits per client and person](#limits-per-client-and-person), stores the request, and, in the same unit of work, records `oauth.backchannel_authentication_requested` and, when the tenant turns the email on, enqueues the message to the person. The client gets `auth_req_id` and starts polling.
2. The webhook carries the event to the tenant's authentication device service, if it has one; the email brings the person to the account page. Neither carries the hint, the binding message or `auth_req_id`.
3. On the account page, the person signed in sees the request, its scopes and its binding message, and presses "Approve" or "Deny". Or the device service asks the person in its own way, and calls the operation `:approve` or `:deny` with the person's identifier.
4. For an approval, Hodor computes the [level of the approval](#the-level-of-an-approval) and compares it with what the sign-in reached: the session's methods on the account page, or the assurance the service vouches for, within the tenant's bound.
5. On the account page, a session below the level is stepped up: the person signs in with what is missing on the sign-in page, comes back to the account page and presses "Approve" again, checked as the first time. A person who cannot reach the level can only deny.
6. The request becomes approved or denied, with who answered, `account_page` or `device_service`, and its event.
7. The client's next poll gets the tokens of an approved request, or `access_denied` for a denied one.

#### The level of an approval

An approval must reach the stronger of two [assurance requirements](tenant.md#assurance-levels):

- **The request's**: the weakest level of the tenant its `acr_values` name, read as the authorization endpoint reads them ([assurance and step-up](#assurance-and-step-up)); none when it names none of the tenant's levels. The levels are read when the person answers, not when the request arrived.
- **The tenant's**: the approval assurance of its [backchannel authentication policy](tenant.md#backchannel-authentication-policy), `multi_factor` unless it chooses `single_factor` or `phishing_resistant`. It names a requirement, not a level's name, so renaming a level never weakens it.

The domain makes the check, whoever approves: `BackchannelRequest::approve` takes the requirement demanded and the assurance the approving sign-in reached, and refuses with `oauth.backchannel_assurance_unmet` when the second is below the first, or when the sign-in reached none. Nothing changes.

#### On the account page

The [account page](../hosted-pages.md#asking-for-consent) lists the requests waiting for the person signed in, through [the interaction interface](../../api/interaction-api.md#backchannel-authentication-requests): pending, not expired, newest first, each with the application's name, the scopes as the consent page words them, `offline_access` said apart, the binding message and when it expires. Beside each, "Approve" and "Deny".

**Approving** is checked against the browser's session:

| The session | What happens |
|---|---|
| Its methods reach the level of the approval | The request is approved, with the session's sign-in: its identifier, the time of its latest method, its methods, and the strongest level of the tenant they reach, as a code carries them ([what the code says](#assurance-and-step-up)) |
| They do not, and the person can reach it with their factors | A [step-up](authentication.md#step-up) of the session is started, carrying every method of the session and demanding the level, as at the authorization endpoint; the browser is given the sign-in cookie of the step-up and sent to `/account/sign-in?continue=account`, which shows its step. When it completes, the browser comes back to the account page, where the request still waits, and the person approves again, with the raised session |
| They do not, and the person cannot reach it | Refused, with `oauth.backchannel_assurance_unreachable`: the page says so, and the person can deny |

Every method of the session counts, whenever it was proven: a backchannel request has no `max_age`. Nothing of the request is kept in the browser while the person steps up; the second approval is checked as the first was.

#### Through an authentication device service

A tenant that has its own application on people's telephones reaches them through it: its server, the **authentication device service**, learns of each request from the webhook `oauth.backchannel_authentication_requested` ([telling the person](#telling-the-person)), asks the person however it can, and reports the answer through [the administration interface](../../api/admin-api.md#backchannel-authentication-requests):

- **Who may.** A service account given the built-in role `authentication_device_service`, which holds the permission `backchannel-authentication:answer` and nothing else ([roles](authorization.md#roles)), calling with an API key of that one scope. The tenant administrator holds the permission too.
- **What it may do.** List the requests waiting for a person, approve one and deny one, naming the person the request names. Another tenant's key is not authenticated, and a request of another tenant is not waiting here.
- **What it vouches for.** An approval names the assurance the service claims the person reached: `single_factor`, `multi_factor` or `phishing_resistant`. The tenant bounds it with the device service assurance of its policy, none unless it sets one: while it is none, no service may approve; an approval that claims more than the bound is refused with `oauth.backchannel_assurance_not_allowed`. The claim must also reach the level of the approval, or it is refused with `oauth.backchannel_assurance_unmet`. Denying names no assurance and is always allowed.
- **The approving sign-in** has no session of Hodor and no method Hodor saw. It is recorded with a new session identifier that names no session, the time of the approval, no method, and as `acr` the strongest level of the tenant the claimed assurance reaches. Its tokens carry no `amr`, a `sid` that no session of Hodor holds, and that `acr`; a refresh token without `offline_access`, which lasts as long as its session, is refused at its first use, and back-channel logout never tells the client.

#### Telling the person

When a request is stored, the person is told in up to two ways, besides the account page they may open themselves:

- **The webhook.** `oauth.backchannel_authentication_requested` is in [the catalog of webhooks](webhooks.md#which-events-are-published). It names the request, the client, the person by identifier and when it expires; never the hint, the binding message or `auth_req_id`.
- **The email**, when the tenant turns it on in its policy. A message `backchannel_authentication_request` ([templates](notification.md#templates)) goes to the person's primary email address, if it is verified, in the person's language, else in English: the tenant's name, the application's name, when the request expires, and a link to the tenant's account page, `{public URL}/tenants/{slug}/account`. It carries no credential, and neither the hint, the binding message nor `auth_req_id`: the person signs in on the account page as anywhere else and reads the binding message there. The binding message stays out of the email because the client's operator writes it, and a message the tenant's own address sends must not carry a client's words. It is enqueued in the unit of work that stores the request, so a request and its message stand or fall together, and it expires with the request. A person with no verified address is sent nothing.

### Ping and push

Issue-156. A client of the **ping** mode is told, at its notification endpoint, that the person answered its request, and then asks the token endpoint as a poll client does; a client of the **push** mode is sent its tokens there, or the person's refusal (sections 10.2, 10.3 and 12 of the specification). Hodor's worker sends both, as it sends [logout tokens](#back-channel-logout). Why it is built this way is [Decision 0101](../../decisions/0101-ping-and-push-notifications-from-the-worker.md).

How a notification goes, from the request to the client's answer:

1. The client posts its request to `bc-authorize` with its `client_notification_token`. The server keeps the request with the token and the `auth_req_id` sealed, and answers `auth_req_id` and `expires_in`.
2. The person approves or denies, which records `oauth.backchannel_authentication_approved` or `oauth.backchannel_authentication_denied` in the outbox.
3. The worker takes the event and makes one notification for the request.
4. The worker leases the notification and opens the token and the `auth_req_id`.
5. It posts to the client's notification endpoint, with `Bearer` and the `client_notification_token`:
   - for ping, `{"auth_req_id": "…"}`, after which the client asks the token endpoint with `auth_req_id`;
   - for push of an approval, the tokens, which the worker issues under a new grant;
   - for push of a denial, `{"error": "access_denied", "auth_req_id": "…"}`.
6. What the client answered decides what follows:
   - a status from 200 to 299: delivered, and the sealed values are erased;
   - no answer, `5xx`, `408` or `429`: tried again after a longer wait, and a push attempt's grant is revoked;
   - any other answer: set aside at once.

#### When a client is notified

**When the person answers.** The outbox hands `oauth.backchannel_authentication_approved` and `oauth.backchannel_authentication_denied` to the OAuth context's handler `BackchannelNotificationFanOut`, beside the audit log; for a request of the ping or push mode it makes one notification, inside the dispatcher's transaction, unique per request, so an event handled again makes none twice. Both events are recorded by `BackchannelAnswers` in the transaction that answers the request ([approving and denying](#approving-and-denying)), so every answer is notified, whoever gives it: the person on the account page or the tenant's authentication device service.

**Which mode.** The request's, recorded when the endpoint accepted it: a client changed meanwhile is notified as it asked when it made the request. A request of the poll mode makes no notification.

**Only while the request lives.** A notification whose request has expired when it is due is set aside without a request: a ping would lead the client to `expired_token`, and no tokens are pushed for an expired request. A request that expires with no answer is not notified ([not built yet](#not-built-yet)).

**Whom.** The request's client, at the notification endpoint it has at the time of each attempt, in the request's tenant only. A client that no longer has the grant, the request's mode or a notification endpoint, or that is disabled, or whose application is, is not called: its notification is set aside, with that reason.

#### The notification endpoint

The client's `backchannel_client_notification_endpoint`, required with the ping and push modes and allowed with no other:

- **One absolute HTTPS address**, with a host, without a name and password or a fragment, at most 2000 characters, all of them printable ASCII without spaces, as a [back-channel logout address](#the-back-channel-logout-address) is. It is kept exactly as it was given.
- **Checked when it is set**, through the `DestinationCheck` port, by the rules of [outbound HTTP](../../security/outbound-http.md): HTTPS only, and every address the name resolves to now must be public. An address that may not be called is refused with `oauth.client_backchannel_notification_endpoint_forbidden`, one that is not HTTPS or cannot be read with `oauth.client_backchannel_notification_endpoint_invalid`, a name that resolves to nothing with `oauth.client_backchannel_notification_endpoint_unresolvable`. The message never repeats what the name resolved to.
- **Checked again at every attempt** by the guarded client, which resolves the name again and refuses a private address: a failed attempt.

#### What is kept for a notification

For a request of a client of the ping or push mode, the endpoint seals the `client_notification_token` and the `auth_req_id` with the tenant's data key ([secrets at rest](../../security/secrets-at-rest.md)), with the purposes `oauth.backchannel_notification_token` and `oauth.backchannel_auth_req_id`, and keeps them in the request's row beside the hash. Only the worker opens them, to write a notification. Both are erased when the notification is delivered or set aside; a request that is never answered keeps them until the cleanup removes it. Neither is ever logged or carried by an event, and the worker's logs of an attempt name the notification, never the address or what was sent.

#### Ping

| Part of the request | Value |
|---|---|
| Method and address | `POST` to the client's notification endpoint |
| `authorization` | `Bearer` and the request's `client_notification_token` |
| `content-type` | `application/json` |
| Body | `{"auth_req_id": "…"}` |

A ping is sent for an approval and for a denial alike; the client learns which at the token endpoint, which answers it as a poll ([polling the token endpoint](#polling-the-token-endpoint)). A ping client may also poll before its notification.

#### Push

**An approval** is sent with the tokens, in the same request as a ping:

```json
{
  "auth_req_id": "q4Zx0b8mR1tYvKcJw3uE7nHsLp2aDf9gTi6oMkWzNy5",
  "access_token": "eyJ…",
  "token_type": "Bearer",
  "expires_in": 600,
  "refresh_token": "…",
  "id_token": "eyJ…"
}
```

- **The tokens are those of a poll** ([polling the token endpoint](#polling-the-token-endpoint)), issued by the worker through the same token service at the attempt: the request is locked, the person must still be allowed to sign in, the grant is made and the request marked redeemed in one unit of work, and the tokens are recorded as a code's are. `refresh_token` comes for a client allowed the `refresh_token` grant. The tokens are never bound: a client whose tokens must be bound may not push ([which clients](#which-clients)).
- **The ID token** also carries `urn:openid:params:jwt:claim:auth_req_id`, the request's `auth_req_id`, and with a refresh token `urn:openid:params:jwt:claim:rt_hash`, the left half of its hash as `at_hash` is made, besides `at_hash` (section 10.3.1). The client checks them, so that it takes tokens only for a request it made.
- **Each attempt issues its own tokens.** An attempt that fails revokes the grant its tokens were issued under, with the reason `push_not_delivered`, so that they are no longer in force wherever Hodor checks them. An attempt that finds the request redeemed under the grant of an earlier attempt whose result was never recorded, because a worker stopped, revokes that grant before it issues anew. A notification set aside revokes the grant of its last attempt.

**A denial**, and an approval of a person who may no longer sign in, is sent as the error of section 12: `{"error": "access_denied", "error_description": "…", "auth_req_id": "…"}`.

A client of the push mode never polls: the token endpoint answers it `unauthorized_client`.

#### How a notification is sent

As a [logout token](#how-it-is-sent) is: no cookie, no redirect followed, 10 seconds an attempt from connecting to the end of the answer, at most 64 kibibytes of an answer, of which Hodor reads only the status. **Delivered means a status from 200 to 299**; the specification asks for `204` and allows `200` with a body, which is not read.

#### Notifications and retries

Sending follows [back-channel logout](#deliveries-and-retries), rule for rule: a short transaction leases a due notification after counting, under a lock of its client, how many of the client's notifications are leased already; the request is made with no transaction open; another short transaction records the result if the notification is still as it was leased. A client never has more than 4 notifications in flight, and a worker sends up to 16 at once.

| What the attempt met | What follows |
|---|---|
| A status from 200 to 299 | Delivered. The sealed values are erased |
| No answer: the address may not be called, the connection failed, the time ran out | Tried again, after 30 seconds, then each wait twice the one before, up to an hour; set aside after the eighth attempt |
| `500` to `599`, `408`, `429` | Tried again, as for no answer |
| Any other status: a redirect, `400` to `499` | Set aside at once: the client refused the notification, and the same bearer token and body would be refused again ([Decision 0101](../../decisions/0101-ping-and-push-notifications-from-the-worker.md#sent-by-the-worker-as-a-logout-token-is)) |
| The request has expired, or the client may no longer be sent to | Set aside without a request |

A notification set aside records `oauth.backchannel_notification_set_aside`, and its sealed values are erased. Without `HODOR_SECRET_KEYS` or `HODOR_PUBLIC_URL` a worker sends nothing: it cannot open the sealed values, sign the tokens or name the issuer; notifications are still made, and wait.

| What | Bound |
|---|---|
| A client's notification endpoint | 1, at most 2000 characters |
| A `client_notification_token` | 1 to 1024 characters |
| Notifications of one request | 1 |
| Attempts of a notification | 8, from 1 to 20 with `HODOR_BACKCHANNEL_LOGOUT_MAX_ATTEMPTS` |
| Waits between attempts | From 30 seconds (`HODOR_BACKCHANNEL_LOGOUT_FIRST_RETRY_MS`), doubling, up to 1 hour, and never past the request's life |
| The time an attempt may take | 10 seconds, from 1 to 30 with `HODOR_BACKCHANNEL_LOGOUT_TIME_LIMIT_SECONDS` |
| The answer of a client | 64 kibibytes, of which only the status is read |
| Notifications in flight to one client, from one worker | 4, 16 |
| How long a notification is kept | As long as its request, which the cleanup removes a day after it expired |

The worker's metrics are `hodor.backchannel_notification.attempts`, by `outcome`, `delivered`, `retrying`, `set_aside` or `skipped`, and `hodor.backchannel_notification.passes`, by `outcome`, `ok` or `error`.

### Limits

What bounds a client: every request it makes names one person and lives at most the tenant's life of a request, ten minutes at most, and the cleanup removes it a day later; a poll faster than the interval is `slow_down`, and each such poll makes the next wait longer. The backchannel authentication endpoint is also the limited endpoint `backchannel_authentication` of [limits on requests](tenant.md#limits-on-requests), counted per address, client and tenant before the client is authenticated, as at the token endpoint ([limits](#limits)).

#### Limits per client and person

Issue-155 ([Decision 0100](../../decisions/0100-approving-a-backchannel-authentication-request.md)). Once the hint has named a person, and before the request is stored:

| Limit | Beyond it |
|---|---|
| At most 5 requests of one client waiting for one person | `access_denied`, "too many requests wait for this person" |
| At most 20 requests waiting for one person, of every client of the tenant | The same |

A waiting request is pending and has not expired: a person who answers, or lets requests expire, can be asked again. A refused request is not stored, sends no message and records no event. The limits bound what a client can put on a person's account page, and in their mailbox when the tenant sends messages. The numbers are fixed. The answer tells a client nothing the request would not have: it is given only for a person the client could already ask.

### Events

| Event type | When |
|---|---|
| `oauth.backchannel_authentication_requested` | The endpoint accepted a request. It carries the request's identifier, the client, the person it names and when it expires; never the hint, the binding message or `auth_req_id` |
| `oauth.backchannel_authentication_approved` | The person approved; carries the request, the client, the person and `through`: `account_page`, or `device_service` for an authentication device service, whose service account is then the actor |
| `oauth.backchannel_authentication_denied` | The person denied; carries the request, the client, the person and `through`, as above |
| `oauth.backchannel_notification_set_aside` | A [notification](#ping-and-push) failed for the last time, its client refused it, or it could no longer be sent; carries the notification, the request, the client and the number of attempts, never the address or a token |

The tokens of an approved request are recorded as a code's are, with `oauth.access_token_issued` and, with a refresh token, `oauth.refresh_token_family_started`, pushed ones too; the grant of a push attempt whose tokens did not reach the client is revoked with `oauth.grant_revoked`. The events are recorded in the audit log; `oauth.backchannel_authentication_requested` is also offered to webhooks.

### Ports

| Port | Purpose |
|---|---|
| `BackchannelRequestStore` | Store a request; find one by the hash of its `auth_req_id` and lock its row for the rest of the unit of work; find one by its identifier, locked likewise; store its new state; list the pending requests of a person; count the requests waiting for a person, of one client and in all, for the [limits](#limits-per-client-and-person) |
| `BackchannelNotices` | Enqueues the [message](#telling-the-person) to the person a request names, in the unit of work that stores the request, when the tenant sends one. The server implements it over the identity, tenant and notification contexts; the OAuth context depends on none of them. Given with the others in `BackchannelPorts`; without it, no message is sent |
| `HintedPersons` | Finds the person a login identifier names, if one of the tenant may sign in. The server implements it over the identity context. Whether the person of an `id_token_hint`, and the person who approved, may still sign in is asked of `PersonStanding`, as for a refresh |
| `SoftwareStatementIssuerStore` | The issuers the tenant trusts, to check a `login_hint_token`; given with the others as `BackchannelPorts` through `with_backchannel_authentication` on the token service. Without it, every `login_hint_token` is `invalid_request` |
| `ClientAssertionStore` | Remembers the `jti` of a signed request, as `backchannel:` followed by it, so that it is never taken for an assertion's |
| `SecretBox` (kernel) | Seals the `client_notification_token` and the `auth_req_id` of a request of a ping or push client, and opens them in the worker |
| `BackchannelNotificationStore` | Store a tenant's notifications, one per request; hold a client while its leases are counted; take a notification for a lease, skipping one another worker holds; count a client's leased notifications; record what an attempt did |
| `DueBackchannelNotifications` | Find the notifications that are due, across tenants. Not bound to a tenant; only the worker is given it |
| `PushedTokens` | Issues the tokens of a push attempt, and revokes those of an attempt that did not reach the client; the token service implements it |
| `HttpClient`, `DestinationCheck` (kernel) | Send a notification, and check a notification endpoint when it is set: the guarded client |

Without `with_backchannel_authentication`, the token service answers the grant with `unsupported_grant_type` and the endpoint with `server_error`.

`BackchannelAnswers`, the person's answer, works through `BackchannelAnswerPorts`: the units of work, the `BackchannelRequestStore`, the `ClientStore`, `ApplicationStore` and `ResourceServerStore`, for the names of what it lists, and the clock. What the tenant's levels and policy demand of an approval is read by the protocol layer, from the tenant context, and given to it.

### Storage

`oauth.backchannel_authentication_request` (migration 0136) holds one row per request, a tenant table under row-level security, its client referenced with the tenant so that its rows go when the client goes:

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `request_hash` | `bytea` | The SHA-256 of `auth_req_id`, 32 bytes, unique in the tenant |
| `client_id` | `uuid` | References `oauth.client` |
| `user_id` | `uuid` | The person the hint named. Not a reference: contexts do not reference each other's tables |
| `scopes`, `audiences` | `text[]` | What the tokens will carry |
| `acr_values` | `text` | As given, or null |
| `binding_message` | `text` | 1 to 64 characters, or null |
| `status` | `text` | `pending`, `approved`, `denied` or `redeemed`, by a check constraint |
| `interval_seconds` | `integer` | 5 to 60; grows at each `slow_down` |
| `last_polled_at` | `timestamptz` | When the client last polled, or null |
| `received_at`, `expires_at` | `timestamptz` | A check constraint keeps the life at 1 to 600 seconds |
| `answered_at` | `timestamptz` | When the person approved or denied; null and only null while pending |
| `answered_through` | `text` | `account_page` or `device_service`: where the answer came from; null and only null while pending, by a check constraint (migration 0143) |
| `session_id`, `signed_in_at`, `methods`, `acr` | `uuid`, `timestamptz`, `text[]`, `text` | The approving sign-in: set for an approved or redeemed request and only then, by a check constraint; `acr` null when no level was reached |
| `grant_id` | `uuid` | The grant made when the tokens were given; set for a redeemed request and only then |
| `redeemed_at` | `timestamptz` | When the tokens were given |
| `delivery_mode` | `text` | `poll`, `ping` or `push`: the client's mode when the request was accepted (migration 0144); `poll` for a request made before |
| `sealed_notification_token`, `sealed_auth_req_id` | `bytea` | For a request of a ping or push client: the `client_notification_token` and the `auth_req_id`, [sealed](../../security/secrets-at-rest.md) (migration 0144); null for a poll client's, and erased once its notification is delivered or set aside. A check constraint keeps both or neither, and neither for a request of the poll mode |

Indexes: the hash, unique in the tenant; the pending requests of a person, for the account page; `expires_at`, for the cleanup. The client's settings are columns of `oauth.client` (migrations 0135 and 0144), described [with the others](#oauthclient).

`oauth.backchannel_notification` (migration 0144) holds one row per [notification](#ping-and-push), a tenant table under row-level security, its request and its client referenced with the tenant, so that its rows go when either goes:

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `request_id` | `uuid` | The request answered, unique in the tenant: one notification per request |
| `client_id` | `uuid` | The client told |
| `mode` | `text` | `ping` or `push` |
| `status` | `text` | `pending`, `delivered` or `set_aside` |
| `attempts` | `integer` | |
| `next_attempt_at`, `leased_until` | `timestamptz` | |
| `last_response_status` | `integer` | |
| `last_error` | `text` | At most 500 characters |
| `created_at`, `finished_at` | `timestamptz` | `finished_at` is set exactly when the notification is not pending |

A partial index on `next_attempt_at` of the pending notifications serves the worker's search across tenants, through its platform connection; each notification is then leased and recorded inside its tenant. A notification goes with its request.

**The cleanup** removes a request a day after it expired, whatever its state, as `backchannel_authentication_requests` ([the cleanup](../../operations/deployment.md#cleanup)), and its notification with it: until then a late poll is answered `expired_token`, and after it `invalid_grant`.

## The device authorization grant

Issue-195. A device without a keyboard, a television or a command-line tool, signs a person in through a code the person types on their phone or computer ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628), "the specification" in this section). The device asks Hodor for two codes: a long **device code**, which it keeps and polls the token endpoint with, and a short **user code**, which it shows the person with an address. The person opens the address, signs in, types the user code, reads which application asks and for what, and allows it; the device's next poll gets the tokens. Why it is built this way is [Decision 0128](../../decisions/0128-the-device-authorization-grant.md).

![How a device signs a person in with a code: the television's client asks Hodor's device authorization endpoint for a device code and a user code, shows the person the user code and an address, and polls the token endpoint; the person opens the address in their phone's browser, signs in on the hosted pages, types the code, reads the application and its scopes, and allows it; the next poll gets the tokens](../../images/diagrams/oauth-device-authorization.svg)

1. The device's client posts to the device authorization endpoint, with its `client_id` and the scopes it wants.
2. Hodor answers a device code, a user code, the address of the device page and how long to wait between polls.
3. The device shows the person the user code, `WDJB-MJHT`, and the address, often as a picture of a code their phone can read.
4. The device polls the token endpoint with the device code, and is answered `authorization_pending` while the person has not answered, or `slow_down` when it polls too fast.
5. The person opens the address on their phone.
6. They sign in, if the browser is not signed in already, and type the user code.
7. The page looks the code up, and Hodor answers the application's name and the scopes it asks for.
8. The page asks the person to go on only if the code is the one their own device shows; the person presses "Allow", or "Deny".
9. The page sends the answer, and the request is approved with the browser's session.
10. The device polls again once the interval has passed.
11. Hodor answers the tokens, once.

### Which clients may poll

A client asks for the grant **`urn:ietf:params:oauth:grant-type:device_code`** among its `grant_types` (section 3.4):

- **A public client may have it**, and names itself with `client_id` alone, as a device that cannot keep a secret does (section 3.1); **a confidential client may have it too**, and proves who it is as at the token endpoint, at both endpoints.
- **Not a client with a principal**, which names no person, nor **a client held to a [security profile](#security-profiles)**: the FAPI profiles list their grants, and this is not one of them. Refused with `oauth.client_grants_invalid` and `oauth.client_security_profile_unkept`.
- **`refresh_token` may come with it**, so that the device keeps access.
- **Not at the [registration endpoint](#the-registration-endpoint)**: the policy of registration cannot allow it, and a registration that asks for it is refused as for any grant the policy does not allow.

No setting of the tenant turns it on or off: discovery names the endpoint and the grant in every tenant, and a client without the grant is answered `unauthorized_client`.

### The device authorization endpoint

The endpoint is at `/tenants/{slug}/oauth2/device-authorization` and answers `POST` with a form only, as the token endpoint does: any other method is answered `405`, a body that is not a form is `invalid_request`, and a parameter given more than once, but `resource`, is `invalid_request`.

**The client proves who it is** exactly as at [the token endpoint](#how-a-client-proves-who-it-is), `invalid_client` with `401` otherwise; a public client sends `client_id`. An assertion's `aud` may also be the address of this endpoint. A client held to a security profile it no longer keeps is `unauthorized_client`, as everywhere.

| Parameter | Rule |
|---|---|
| `scope` | Required. Only scopes the client is allowed; each scope that is not one of OpenID Connect's must be defined by a resource server of the request, as at the authorization endpoint. Otherwise `invalid_scope`. `openid` is not required: with it the device is given an ID token |
| `resource` | Optional, up to 10: the resource servers the tokens are for, as at the [authorization endpoint](#checking-the-request). An unknown one is `invalid_target` |
| `authorization_details` | Optional, from Issue-197: [the parameter](#the-parameter), shown on the device page. With it, `scope` may be left out. Otherwise `invalid_authorization_details` |

**The checks**, in order; the first that fails decides the answer: the body and its parameters; the client proves who it is; the client has the grant, otherwise `unauthorized_client`; `scope`, then `resource`, then `authorization_details`. Then the request is stored, with its user code, and answered.

**The answer**, status `200`, with `Cache-Control: no-store` and `Pragma: no-cache`:

```json
{
  "device_code": "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS",
  "user_code": "WDJB-MJHT",
  "verification_uri": "https://id.example.com/tenants/acme/account/device",
  "verification_uri_complete": "https://id.example.com/tenants/acme/account/device?user_code=WDJB-MJHT",
  "expires_in": 600,
  "interval": 5
}
```

- **`device_code`** is 32 random bytes from the operating system, written as base64url without padding, 43 characters. Hodor keeps only its SHA-256; the code itself is stored nowhere, logged nowhere and carried by no event.
- **`user_code`** is described [below](#the-user-code).
- **`verification_uri`** is [the device page](#the-device-page) of the tenant; **`verification_uri_complete`** is the same page with the user code, which fills the field in and approves nothing.
- **`expires_in`** is 600: both codes live ten minutes.
- **`interval`** is 5: the device waits at least that long between two polls.

**Errors** are JSON with `error` and `error_description`, status `400`, as at the token endpoint (section 3.2): `invalid_client` with `401` and `WWW-Authenticate`, and a failure of storage with `500` and `server_error`. The endpoint is the limited endpoint `device_authorization` of [limits on requests](tenant.md#limits-on-requests), counted per address, client and tenant before the client is authenticated.

### The user code

| Property | Rule |
|---|---|
| Letters | Eight, of the twenty consonants `BCDFGHJKLMNPQRSTVWXZ`: no vowel, so no word is spelled, and none that looks like a digit or another letter (section 6.1). About 2.6 × 10¹⁰ codes |
| Drawn | From the operating system's random bytes, each letter alike likely |
| Shown | In capitals, as two groups of four with a hyphen: `WDJB-MJHT` |
| Read | In any case, without hyphens or spaces. Anything that is then not eight letters of the alphabet is no code, looked up nowhere |
| Kept | As the SHA-256 of its eight capitals, unique in the tenant; a code drawn that the tenant already holds is drawn again, up to three times |
| Lives | As long as its request, 600 seconds, and only while the request is pending: once the person approves or denies, it names nothing |

### The device page

The page where the person types the code is a page of [the hosted pages](../hosted-pages.md#the-device-page), `/tenants/{slug}/account/device`. It works through two routes of [the interaction interface](../../api/interaction-api.md#a-devices-code), each only for a browser with a session, each counted as the limited endpoint `device_verification`, 20 requests a minute per address and 6,000 per tenant:

| Route | What it does |
|---|---|
| `POST /interaction/device`, `{"user_code": "…"}` | Looks the code up: the name the person knows the application by, its scopes worded as the consent page words them, whether it asks for `offline_access`, and when the request expires |
| `POST /interaction/device/answer`, `{"user_code": "…", "decision": "allow"}` or `"deny"` | Approves or denies the request, with the CSRF token of the session. Answers `{"status": "approved"}` or `{"status": "denied"}` |

**One answer for every code that is not waiting.** A code that is not eight letters of the alphabet, unknown, expired, already approved, denied or redeemed, or of another tenant is answered `404` with `oauth.user_code_unknown`, alike. A code is looked up only in the tenant of the address, under row-level security.

**Approving** is the session's sign-in, as on the [account page](#on-the-account-page) for backchannel authentication: the session's identifier, the time of its latest method, its methods, and the strongest of the tenant's levels they reach. No level is demanded, since a device request names none. The approval is also the person's consent to the scopes it shows, for that request only: it records no consent that a later request would find. **Denying** is always allowed. Both record their event, and the code is then used: it names nothing for anyone, the person who answered included.

**Phishing.** A person can be sent a code an attacker started, with a message that asks them to type it (section 5.4). The page shows, before any answer, the application's name and what it asks for, and says to go on only if the code is the one the person's own device shows; and a code in the address only fills the field in. Nothing is answered without a press of "Allow" or "Deny" on the page ([Threat-OAuth-13](../../security/threat-model.md#oauth-2x)).

### Polling for a device request

The device polls the token endpoint with `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `device_code` and its `client_id` (section 3.4), proving who it is as for any grant; a [DPoP](#dpop) proof or a [certificate](#certificate-bound-access-tokens) binds the tokens it gets as for any grant. The checks follow those of a [backchannel poll](#polling-the-token-endpoint), in order:

1. **The grant.** The client must have it; otherwise `unauthorized_client`. `device_code` missing is `invalid_request`.
2. **The request** is found by the SHA-256 of `device_code`, only in the tenant of the address, and **its row is locked** until the poll is answered. A value that is not Hodor's shape, an unknown request, one of another tenant and one of another client are all `invalid_grant`, alike; a request of another client is not touched.
3. **Used before**: a request whose tokens were given is `invalid_grant`.
4. **Expired**: a request past its life is `expired_token`, whatever its state.
5. **Too fast**: a poll of a pending request that comes before the last poll plus the request's interval is `slow_down`, and the interval grows by 5 seconds, to 60 at most, for every later poll (section 3.5). A request the person has answered is answered at once, however soon.
6. **Pending**: `authorization_pending`. The poll is recorded.
7. **Denied**: `access_denied`, at every poll until the request expires.
8. **Approved**: the person must still be allowed to sign in, otherwise `access_denied`; then the request is marked as redeemed, and its grant made, in the unit of work that holds the lock, and the tokens are given **once**.

**The tokens** are those of a code ([redeeming a code for tokens](#redeeming-a-code-for-tokens)), for the person who approved, the scopes and audiences of the request, and the approving sign-in: an access token; an ID token when the scopes hold `openid`, with no `nonce`, and the `auth_time`, `acr`, `amr` and `sid` of the session; a refresh token for a client allowed the `refresh_token` grant. The grant records the session, so that [back-channel logout](#back-channel-logout) tells the client when it ends.

### The states of a device request

| State | A poll answers | The code on the device page | May become |
|---|---|---|---|
| Pending | `authorization_pending`, or `slow_down` | The application and its scopes | Approved or denied, by a person signed in, before it expires |
| Approved | The tokens, once, however soon | `oauth.user_code_unknown` | Redeemed, by a poll |
| Denied | `access_denied`, however soon | `oauth.user_code_unknown` | Nothing |
| Redeemed | `invalid_grant` | `oauth.user_code_unknown` | Nothing |
| Any state but redeemed, past its life | `expired_token` | `oauth.user_code_unknown` | Nothing |

The rules are the domain's (`DeviceAuthorization`): it is answered once, by one person, and redeemed once.

### Limits

| What | Bound |
|---|---|
| The life of a request and of its codes | 600 seconds |
| The interval between polls | 5 seconds, growing by 5 at each `slow_down`, to 60 |
| Requests to the device authorization endpoint, `device_authorization` | 120 a minute per address, 600 per client, 6,000 per tenant: the installation's ceilings, which a tenant may lower |
| Codes typed, looked up or answered, `device_verification` | 20 a minute per address, 6,000 per tenant |
| How long a request is kept | Until the cleanup removes it, a day after it expired |

An address that guesses reaches at most 20 codes a minute, among 2.6 × 10¹⁰, each of which lives ten minutes ([Threat-OAuth-17](../../security/threat-model.md#oauth-2x)).

### Events

| Event type | When |
|---|---|
| `oauth.device_authorization_requested` | The endpoint accepted a request. It carries the request's identifier, the client and when it expires; never a code |
| `oauth.device_authorization_approved` | A person approved; carries the request, the client and the person, who is the actor |
| `oauth.device_authorization_denied` | A person denied; carries the request, the client and the person |

The tokens are recorded as a code's are, with `oauth.access_token_issued` and, with a refresh token, `oauth.refresh_token_family_started`. The events are recorded in the audit log, and offered to no webhook.

### Ports

| Port | Purpose |
|---|---|
| `DeviceAuthorizationStore` | Store a request, refused with `oauth.user_code_taken` when its user code is the tenant's already; find one by the hash of its device code, and one pending by the hash of its user code, each with its row locked for the rest of the unit of work; store its new state |

The token service is given it with `with_device_authorization`; without it, the endpoint answers `server_error` and the grant `unsupported_grant_type`. The person's answer is the use case `DeviceAnswers`, through `DeviceAnswerPorts`: the units of work, the `DeviceAuthorizationStore`, the `ClientStore`, `ApplicationStore` and `ResourceServerStore`, for the names of what it shows, the digest that hashes a typed code, and the clock.

### Storage

`oauth.device_authorization` (migration 0186) holds one row per request, a tenant table under row-level security, its client referenced with the tenant so that its rows go when the client goes:

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `device_code_hash` | `bytea` | The SHA-256 of `device_code`, 32 bytes, unique in the tenant |
| `user_code_hash` | `bytea` | The SHA-256 of the user code's eight capitals, 32 bytes, unique in the tenant |
| `client_id` | `uuid` | References `oauth.client` |
| `scopes`, `audiences` | `text[]` | What the tokens will carry |
| `status` | `text` | `pending`, `approved`, `denied` or `redeemed`, by a check constraint |
| `interval_seconds` | `integer` | 5 to 60; grows at each `slow_down` |
| `last_polled_at` | `timestamptz` | When the device last polled, or null |
| `received_at`, `expires_at` | `timestamptz` | A check constraint keeps the life at 1 to 600 seconds |
| `user_id`, `answered_at` | `uuid`, `timestamptz` | The person who answered, and when; null and only null while pending, by a check constraint. `user_id` is not a reference: contexts do not reference each other's tables |
| `session_id`, `signed_in_at`, `methods`, `acr` | `uuid`, `timestamptz`, `text[]`, `text` | The approving sign-in: set for an approved or redeemed request and only then |
| `grant_id`, `redeemed_at` | `uuid`, `timestamptz` | The grant made when the tokens were given, and when; set for a redeemed request and only then |

Indexes: the two hashes, unique in the tenant; `expires_at`, for the cleanup. **The cleanup** removes a request a day after it expired, whatever its state, as `device_authorizations` ([the cleanup](../../operations/deployment.md#cleanup)): until then a late poll is answered `expired_token`, and after it `invalid_grant`. **Erasing a person** removes the requests they answered ([a person's data](identity.md#a-persons-data)).

### Conformance

The OpenID conformance suite has no plan for the device authorization grant: none of the plans of `release-v5.3.5`, which [the conformance stack](../../operations/conformance.md) runs, names RFC 8628, and no profile of the OpenID Foundation certifies it. Hodor runs none for it. Its own tests and [the demonstration of the grant](../../operations/quick-start.md#the-demonstration-of-the-device-authorization-grant) stand in.

## The JWT bearer grant

> [!NOTE]
> Why it is built this way is [Decision 0133](../../decisions/0133-the-jwt-bearer-grant.md).

Issue-196. A client trades an **assertion**, a JSON Web Token that an issuer the tenant trusts signed about a person or a workload, for an access token for that person or workload ([RFC 7523, section 2.1](https://www.rfc-editor.org/rfc/rfc7523#section-2.1), on [RFC 7521, section 4.1](https://www.rfc-editor.org/rfc/rfc7521#section-4.1)). Nobody signs in at Hodor: the issuer vouches that its subject authorized the access elsewhere, and the tenant decides, issuer by issuer, which clients may present its assertions, which scopes they may get and who its `sub` may name. The assertion is used once, lives minutes, and is for this tenant alone.

![How a client trades an assertion for an access token, in four lanes, the trusted issuer, the client, Hodor's token endpoint and the issuer's key set address: the client gets a signed assertion from the trusted issuer and posts it to the token endpoint while proving who it is; the token endpoint checks the client and the issuer, fetches the key set from the issuer's key set address when it keeps none, checks the algorithm, the signature, the audience and the times, remembers the assertion's identifier, maps the subject by the issuer's rule and checks the scopes, and answers an access token without a refresh token](../../images/diagrams/oauth-jwt-bearer-grant.svg)

1. The client asks the issuer for an assertion, by whatever means the two agree: Hodor plays no part.
2. The issuer answers an assertion it signed: `iss` its own identifier, `sub` the subject, `aud` the tenant's issuer, `iat`, `exp` and `jti`.
3. The client posts it to the token endpoint, with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, and proves who it is by its own method.
4. Hodor checks that the client has the grant, that the tenant names the assertion's issuer, and that the issuer lists the client.
5. When it keeps none of the issuer's keys younger than an hour, or none with the assertion's `kid`, Hodor fetches the issuer's key set address, at most once a minute. An issuer given its keys is never fetched.
6. The address answers the issuer's key set.
7. Hodor checks the algorithm, the signature, the audience and the times.
8. Hodor remembers the assertion's `jti` for the issuer until the assertion expires; one it saw before is refused.
9. Hodor maps `sub` by the issuer's subject rule to a person or a workload of the tenant that may act, and checks the scopes.
10. Hodor answers an access token for that person or workload, and no refresh token.

### Which clients may present an assertion

A client asks for the grant **`urn:ietf:params:oauth:grant-type:jwt-bearer`** among its `grant_types`:

- **Only a confidential client may have it, and it proves who it is** at the token endpoint by its own method, whatever it is; RFC 7523 lets a client stay anonymous (section 3.1), Hodor does not. A public client is refused when it is saved, with `oauth.client_grants_invalid`.
- **Not a client with a principal**, which is a workload's own credential, nor **a client held to a [security profile](#security-profiles)**, whose grants the profiles list without this one. Refused with `oauth.client_grants_invalid` and `oauth.client_security_profile_unkept`.
- **Never with `refresh_token`**: the grant gives no refresh token, so `refresh_token` still needs a grant that does.
- **Not at the [registration endpoint](#the-registration-endpoint)**: the registration policy cannot allow it.
- **An issuer lists the clients that may present its assertions.** A client with the grant presents the assertions only of the issuers that list it.

No setting of the tenant turns the grant on or off: discovery names it in every tenant, and a tenant that names no issuer of assertions refuses every assertion.

### The issuers of assertions a tenant trusts

A tenant names the **issuers of assertions** it trusts. They are not the [issuers of software statements](#the-issuers-a-tenant-trusts): those say what a client may register as, these speak for the tenant's people and workloads. An issuer of one tenant is unknown to every other, even one that names the same `iss`.

| Property | Rule |
|---|---|
| Issuer | The text an assertion's `iss` must hold, compared exactly, character by character: 1 to 2000 characters without control characters, an address or a name as the issuer writes it. Once per tenant. **Never the tenant's own issuer**, at the installation's address or at its own host, so that none of Hodor's own tokens can be presented as an assertion. Never changed |
| Name | 1 to 100 characters without control characters, for administrators |
| Keys | 1 to 5 public keys, each checked as [a client's key](#keys) is: a `kid` once among them, no private part, an accepted kind, `use` `sig` or none. Each fits at least one of the issuer's algorithms |
| Key set address | In place of keys, never with them: an HTTPS address, checked as a client's [key set address](#keys-at-the-clients-address) is, and its destination through the `DestinationCheck` port when it is new |
| Algorithms | 1 to 3 of `ES256`, `RS256` and `PS256`, each once; all three unless given |
| Clients | 1 to 20 clients of the tenant, each once, each confidential and without a principal: those that may present its assertions |
| Scopes | 1 to 50 scopes, each once, each written as [a scope](#scopes-a-client-may-ask-for) is, none of OpenID Connect's (`openid`, `profile`, `email`, `address`, `phone`, `offline_access`, `groups`): the most a token of its assertions may carry |
| Most lifetime | How long one of its assertions may live, from `iat` to `exp`: 60 to 3600 seconds; 300 unless given |
| Subject rule | How its `sub` is mapped to a person or a workload: `user_id`, `linked_identity` with an identity provider of the tenant, or `workload_bindings` with 1 to 100 bindings; see [who an assertion names](#who-an-assertion-names) |
| How many | A tenant names at most 20 issuers of assertions |

**Changing an issuer** replaces everything but its issuer, as a whole, with optimistic locking. A change applies from the next request; a token already issued stays in force. **Removing an issuer** refuses its assertions from the next request, and **stops every token issued for its assertions at once**: each token's [record](#the-register-of-access-tokens) names its issuer, and goes with it.

**The keys at an issuer's key set address** are fetched and kept as [a client's are](#keys-at-the-clients-address), by the same `ClientKeySets` of the server, for the tenant, the issuer and the address together: through the guarded outbound client, with no redirect followed, in 5 seconds and 64 kibibytes at most, the first 20 usable keys read; kept for one hour at most; fetched again before the hour only for a `kid` the kept set lacks, or when none fits the algorithm, and never more than once a minute per issuer; a failed fetch changes nothing kept, and an issuer without a kept set has no keys until a fetch succeeds. The keys are never stored.

| Refusal | Code |
|---|---|
| An issuer, a name, algorithms, scopes or a most lifetime that break their rule, the tenant's own issuer, keys that fit none of the algorithms, or keys and a key set address both or neither | `oauth.assertion_issuer_invalid`, whose detail says the rule |
| A key, or a key set address, that breaks its rule | `oauth.client_key_invalid`; `oauth.client_jwks_uri_invalid`, `oauth.client_jwks_uri_forbidden` or `oauth.client_jwks_uri_unresolvable` |
| A client that is not one of the tenant's, is public, or has a principal | `oauth.assertion_issuer_client_invalid` |
| A subject rule that is not one of the three, an identity provider that is not one of the tenant's, a binding's subject empty, longer than 255 characters or given twice, or a workload that is not a service account or an agent of the tenant, or is deleted | `oauth.assertion_issuer_subject_invalid`, whose detail says the rule |
| An issuer the tenant already names | `oauth.assertion_issuer_taken` |
| A twenty-first issuer | `oauth.too_many_assertion_issuers` |
| No such issuer in this tenant | `oauth.assertion_issuer_not_found` |
| Someone else changed the issuer since it was read | `request.precondition_failed`, as [the conventions](../../api/admin-conventions.md#changing-what-someone-else-changed) say |

### Who an assertion names

Each issuer has one **subject rule**. It decides who `sub` may name, and nothing in the assertion chooses another:

| Rule | `sub` holds | It names |
|---|---|---|
| `user_id` | A user identifier of the tenant, as Hodor writes it | That person. A service account or an agent is never found by this rule |
| `linked_identity`, with one identity provider of the tenant | The person's subject at that provider, compared exactly | The person the [link](federation.md#links) of that provider and that subject belongs to, while the provider is enabled |
| `workload_bindings`, with 1 to 100 bindings | The subject of one of the issuer's bindings, compared exactly | The service account or the agent that binding names |

A **binding** is a pair of a subject, 1 to 255 characters, once per issuer, and a workload of the tenant: the issuer acts as that workload when its `sub` is that subject, such as `repo:acme/billing:ref:refs/heads/main` for a job of a continuous integration service. The identifier of a workload is a subject like any other.

- **A person is never found by an email address, a username or a name**, which can pass to someone else; only by their identifier, or by a link's subject, which cannot ([Threat-Federation-11](../../security/threat-model.md#social-login-and-federation)).
- **The subject must exist and may act**: a person who [may sign in](identity.md#lifecycle), a workload that is active. A subject the rule maps to nobody, an unknown identifier, a person of another tenant, a workload through `user_id`, a subject no link or binding holds, a link of a disabled provider, a deleted workload, is refused as `subject_unknown`; a person who may not sign in, or a disabled workload, as `subject_inactive`. Both are answered `invalid_grant`.

The person or workload is found through the `AssertionSubjects` port, which the server answers over the identity and federation contexts.

### The request

With `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`:

| Parameter | |
|---|---|
| `assertion` | Required, once: one JSON Web Token in compact form, signed by the issuer |
| `scope` | Optional: the scopes asked for |
| `resource` | Optional, once: the resource server the token is for, as for [client credentials](#client-credentials) |
| `authorization_details` | Refused with `invalid_request`, as with client credentials: no person agrees to [details](#rich-authorization-requests) here, and an issuer cannot speak for one (Issue-197) |

The client proves who it is as for any grant ([how a client proves who it is](#how-a-client-proves-who-it-is)), `invalid_client` with `401` otherwise, and must have the grant, `unauthorized_client` otherwise. A request with `client_id` alone names a public client, which never has the grant.

### Checking an assertion

The assertion is checked in this order. The first rule it breaks is answered `invalid_grant`, status `400`, with the same `error_description` whatever the rule, as [RFC 7521, section 4.1.1](https://www.rfc-editor.org/rfc/rfc7521#section-4.1.1) asks; the reason is in Hodor's logs, and for steps 9 and 10 in the audit log too. Nothing the assertion says is used before its signature has been checked, but `iss`, read only to know whose keys to check it with.

| Step | Refused when |
|---|---|
| 1. The parameter | `assertion` is missing or given twice: `invalid_request`, the only step answered otherwise |
| 2. Shape | It is larger than 16 kibibytes, is not three base64url parts, its header or its claims are not JSON objects, or its `iss` is not text |
| 3. Issuer | Its `iss` is not an issuer of assertions of this tenant, or the issuer does not list the client |
| 4. Header | `alg` is not one of the issuer's algorithms; it holds `crit`; or `typ` is `at+jwt` or `application/at+jwt`, an access token. `jku`, `jwk`, `x5u` and `x5c` are never read: no key comes from the assertion |
| 5. Key and signature | As for [a client's assertion](#checking-a-client-assertion): the header names a `kid` the issuer does not have, or none while more than one of its keys fits the algorithm; the key does not fit the algorithm; or the signature does not verify over the first two parts, exactly as they arrived |
| 6. `aud` | It is not one value, a text or an array of one, or that value is neither the tenant's issuer nor its token endpoint, `{issuer}/oauth2/token`, nor the token endpoint at [the address for mutual TLS](#the-endpoints-for-mutual-tls) when the operator gives one. The issuer is that of the address the request reached: `https://{host}` at [the tenant's host](tenant.md#a-tenants-host), the installation's `/tenants/{slug}` issuer otherwise, so that an assertion made for one address is refused at the other. Compared exactly |
| 7. Times | `exp` is missing or in the past; `iat` is missing or in the future; `exp` minus `iat` is more than the issuer's most lifetime; `nbf` is in the future. Each is a whole number of seconds since 1970, and 60 seconds are allowed for clocks |
| 8. Claims | `jti` or `sub` is missing, is not text or is longer than 255 characters; `client_id`, when present, is not the client's identifier; `scope`, when present, is not text |
| 9. Used once | Its `jti` was seen before for this issuer in this tenant |
| 10. Subject | The issuer's [subject rule](#who-an-assertion-names) maps `sub` to nobody, or to someone who may not act |

**An assertion is used once.** As soon as steps 2 to 8 have passed, and before the subject is mapped, its `jti` is remembered for the tenant and the issuer's text until the assertion can no longer be accepted, its `exp` plus the 60 seconds allowed for clocks. A second request with the same `jti` is refused, even when the first one was refused afterwards, for its subject or its scopes: an assertion that was sent once may have been seen by someone else. Of two requests with the same assertion at the same moment, exactly one goes on. The register is kept per issuer, not per client, so that two clients an issuer lists cannot each use one assertion; and by the issuer's text, so that removing an issuer and naming it again forgets nothing.

**Then the scopes and the resource**, and the binding of the token:

- **What the token may carry** is what all of these allow: the scopes the client is allowed, the issuer's scopes, the scopes the tenant's resource servers define, and the assertion's own `scope`, its scopes separated by spaces, when it has one. Without `scope` in the request, the token carries every scope that meets all four; with it, each scope asked must meet all four. A scope that does not, or none left, is `invalid_scope`.
- **`resource`**, when given, names one resource server of the tenant, and every scope must be one it defines; otherwise `invalid_target`. Without it, the token is for every resource server that defines one of its scopes.
- **A [DPoP](#dpop) proof or a [certificate](#certificate-bound-access-tokens)** binds the token as for any grant.

### The access token of an assertion

The token is an [access token](#the-access-token) like any other, issued to the client for the subject:

- **`sub` is the person**, as the client knows them: their user identifier, or for a [pairwise client](#pairwise-subject-identifiers) the pairwise identifier of its sector. **Or the workload**, by its identifier, with `principal_kind` `service_account` or `agent`. `client_id` is the client.
- `aud` and `scope` are those of the checks above; `iat`, `exp` and `jti` as for every token. **It lives the client's access token lifetime**, from its [token policy](#token-policy), an hour at most.
- **It carries nothing a sign-in would say**: no `auth_time`, `acr`, `amr`, `org_id` or `groups`, and no claim of a [claim mapper](#what-mappers-apply-to): nobody signed in at Hodor. **Nothing of the assertion is copied into it.** It carries no `act`: `act` is what [token exchange](#token-exchange) writes, an agent acting for a person, and the client is named by `client_id`.
- **No refresh token, no ID token**: a client that needs a new token sends a new assertion ([RFC 7521, section 4.1](https://www.rfc-editor.org/rfc/rfc7521#section-4.1)). **No grant and no consent** are recorded: the issuer's authorization stands in for the person's.
- **Its record in [the register](#the-register-of-access-tokens)** names the client, the person or the workload as its principal, and the issuer. It is in force while the person may sign in or the workload is active, asked of `PersonStanding` each time, and while the tenant still names the issuer. A person suspended or removed, a workload disabled or deleted, or the issuer removed, stops the token at once wherever Hodor is asked.

The answer is the token endpoint's [answer](#the-answer), with `token_type` `Bearer`, or `DPoP` for a token bound to a key, and without `refresh_token` or `id_token`.

### Limits

| What | Bound |
|---|---|
| Requests to the token endpoint, `token` | Its [limits](tenant.md#limits-on-requests), per address, client and tenant, counted before the assertion is read. The grant adds no limited endpoint |
| An assertion | 16 kibibytes; `jti` and `sub` 255 characters each |
| An assertion's life, from `iat` to `exp` | The issuer's most lifetime, 60 to 3600 seconds, 300 unless given; 60 seconds allowed for clocks |
| How long a `jti` is remembered | Until the assertion's `exp` plus 60 seconds: at most an hour and a minute after it was issued |
| Fetches of an issuer's key set address | One a minute per issuer for a `kid` it lacks, and at least one an hour while it is used; 5 seconds and 64 kibibytes each |
| Issuers of assertions | 20 a tenant; 5 keys, 20 clients, 50 scopes and 100 bindings an issuer |

### Events

| Event type | When |
|---|---|
| `oauth.jwt_bearer_token_issued` | An access token was issued for an assertion. The client is the actor. It carries the client, the issuer by its identifier and its text, the assertion's `jti`, the person or the workload with its kind, the scopes, the audiences, the token's `jti` and when it expires; never the assertion or its `sub`. The person or workload is a target, so the record is in the export of their data |
| `oauth.jwt_bearer_assertion_refused` | An assertion whose signature verified was refused at step 9 or 10 of [checking an assertion](#checking-an-assertion). The client is the actor. It carries the client, the issuer, the assertion's `jti`, the reason, `replayed`, `subject_unknown` or `subject_inactive`, and the person or workload when one was found; never `sub`. Refusals before the signature verified are logged only |
| `oauth.assertion_issuer_added` | An issuer of assertions was named. Carries its identifier, the issuer, its name, how many keys it was given or its key set address, its algorithms, its clients, its scopes, its most lifetime, its subject rule with the identity provider or how many bindings |
| `oauth.assertion_issuer_changed` | An issuer of assertions was changed. Carries the same, as it is now |
| `oauth.assertion_issuer_removed` | An issuer of assertions was removed. Carries its identifier and the issuer |

The events are recorded in the audit log, and offered to no webhook.

### Operations

| Use case | What it does |
|---|---|
| Name an issuer of assertions | Checks every property, the clients through the client store, the identity provider and the workloads through `AssertionSubjects`, the key set address for a public destination, that the tenant does not name the issuer already, and names fewer than 20; records it |
| Change an issuer of assertions | Checks the new properties as when it is named, only a new key set address for its destination, under a lock of its row and the version read; records it |
| Remove an issuer of assertions | Removes it, its clients and bindings, and the records of the tokens issued for its assertions, at once |
| Read and list issuers of assertions | One issuer, or every issuer of the tenant, newest first, with its keys or its address |
| Trade an assertion | The token endpoint: [checking an assertion](#checking-an-assertion), then the token |

Administrators reach them through [the administration interface](../../api/admin-api.md#issuers-of-assertions), under `/assertion-issuers`, with `applications:read` and `applications:write`, naming and changing one needing a recent sign-in through the console; and through `hodor-cli assertion-issuer` ([the command-line tool](#the-command-line-tool)).

### Ports

| Port | Purpose |
|---|---|
| `AssertionIssuerStore` | Name an issuer with its clients and bindings, refused with `oauth.assertion_issuer_taken` when the tenant names its issuer already; change one under a lock of its row, only from the version read; remove one; find one by its identifier, and by its issuer's text within the tenant |
| `JwtBearerAssertionStore` | Remember an assertion's `jti` for the tenant and the issuer until it expires. It answers whether this was the first time, so that of two requests with the same assertion at the same moment exactly one goes on |
| `AssertionSubjects` | Find the person or the workload a subject rule names: a person by user identifier, a person by the link of an enabled provider and a subject, a workload by identifier, each with whether it may act; and say whether an identity provider and a workload are the tenant's, for the operations. The server answers it over the identity and federation contexts |
| `ClientKeySets` | The keys at an issuer's key set address, kept for the tenant, the issuer and the address, as for clients and issuers of software statements |
| `PersonStanding` | Whether the person or the workload of a token may still act, as for every token with a principal |

The token service is given the first three with `with_jwt_bearer`; without them, the grant is answered `unsupported_grant_type`.

### Storage

Migration 0196 holds the issuers; migration 0197 the register of assertions seen. Every table is a tenant table under row-level security.

`oauth.assertion_issuer`:

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `issuer` | `text` | Unique in the tenant, compared byte for byte; 1 to 2000 characters |
| `name` | `text` | 1 to 100 characters |
| `keys`, `jwks_uri` | `jsonb`, `text` | Its public keys, empty when it has an address; its key set address, or null. One or the other, by a check constraint |
| `algorithms` | `text[]` | 1 to 3 of `ES256`, `RS256` and `PS256` |
| `scopes` | `text[]` | 1 to 50 |
| `max_lifetime_seconds` | `integer` | 60 to 3600 |
| `subject_rule` | `text` | `user_id`, `linked_identity` or `workload_bindings`, by a check constraint |
| `identity_provider_id` | `uuid` | The provider of `linked_identity`, and only then; not a reference, since contexts do not reference each other's tables |
| `created_at`, `updated_at` | `timestamptz` | |

`oauth.assertion_issuer_client` holds `tenant_id`, `issuer_id` and `client_id`, the three its primary key, referencing the issuer and the client within the tenant, so that a row goes when either goes. `oauth.assertion_issuer_binding` holds `tenant_id`, `issuer_id`, `subject`, 1 to 255 characters, and `workload_id`, with the tenant, the issuer and the subject as primary key, referencing the issuer; the workload is not a reference. Both are indexed by their issuer. A binding names a workload, never a person, so [erasing a person](identity.md#erasure) leaves it.

`oauth.access_token` gains `assertion_issuer_id`, `uuid` or null, referencing `oauth.assertion_issuer` within the tenant and removed with it, so that removing an issuer leaves its tokens without a record, which is [not in force](#the-register-of-access-tokens).

`oauth.jwt_bearer_assertion` holds `tenant_id`, `issuer`, `text` compared byte for byte, `jti`, `text` of 1 to 255 characters compared byte for byte, and `expires_at`, with the tenant, the issuer and the `jti` as primary key, indexed on `expires_at`. It references nothing, so that an issuer removed and named again finds what was remembered. **The cleanup** removes a row once it expired, as `jwt_bearer_assertions` ([the cleanup](../../operations/deployment.md#cleanup)).

### Conformance

The OpenID conformance suite has no plan for the JWT bearer grant, and no profile of the OpenID Foundation certifies it. Hodor's own tests, the cross-tenant suite extended to assertions and the demonstration of [Issue-198](../../product/epics.md#slice-grants-epics-19-and-22) stand in.

## Rich authorization requests

Issue-197 builds them. A client asks for exactly what it needs, one payment of 45 euros, one file, one tool, with the parameter `authorization_details` ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396), "the specification" in this section): a JSON array of **details**, each an object whose `type` decides what else it may hold. The tenant's administrator registers each **type** on the resource server it is for, with a JSON Schema and the words the consent page uses; Hodor checks every detail against its type, asks the person, keeps what they agreed to with the grant, and gives it to the resource server in the access token and at introspection. Why it is built this way is [Decision 0136](../../decisions/0136-rich-authorization-requests.md).

![How a client asks for a payment with rich authorization requests: the administrator registers the type on the resource server; the client pushes its request with authorization_details to Hodor's pushed request endpoint, which checks each detail against its type; the person's browser opens the consent page, which shows the details in the administrator's words; the client redeems the code at the token endpoint and gets an access token carrying the details; the resource server reads them from the token or at introspection](../../images/diagrams/oauth-rich-authorization-requests.svg)

1. An administrator registers the type `payment_initiation` on the payments interface's resource server, with its schema, its name and its summary in each language.
2. The client pushes its request to the pushed request endpoint, with `authorization_details` holding one payment.
3. Hodor checks the detail against its type: a type the tenant registered, that the client may ask for, and a detail its schema accepts.
4. The client sends the person's browser to the authorization endpoint with the reference, and Hodor sends it on to the consent page.
5. The consent page shows the payment in the administrator's words, with the client's values set apart, and the person allows it.
6. The client redeems the code at the token endpoint.
7. Hodor answers an access token whose `authorization_details` hold the payment, and the same details in the token response.
8. The client calls the payments interface with the access token.
9. The resource server reads the details from the token, or asks the introspection endpoint.

### Types of authorization details

A type is registered on one [resource server](#resource-servers) and says what a detail of that type may hold.

| Field | Rule |
|---|---|
| Identifier | An `AuthorizationDetailsTypeId` |
| Resource server | The resource server whose interface the type is for. Never changes |
| Type | What a detail's `type` holds: 1 to 255 printable ASCII characters without spaces, such as `payment_initiation` or `https://scheme.example.org/files`, compared byte for byte. **Unique in the tenant**, so that a detail names one resource server, and never changed, since tokens name it |
| Display | For each language of the hosted pages, `en` required and `pt-BR` optional: a **name**, 1 to 100 characters, such as "Payment", and a **summary**, 1 to 300 characters with up to 10 placeholders, such as `Pay {/instructedAmount/amount} {/instructedAmount/currency} to {/creditorName}`. Neither may hold a control character |
| Schema | A JSON Schema of [Hodor's profile](#the-schema-of-a-type), at most 16 kibibytes |

A resource server has at most 20 types and a tenant at most 200; a twenty-first is refused with `oauth.too_many_authorization_details_types`, and a type the tenant already has with `oauth.authorization_details_type_taken`.

**A placeholder** is a JSON pointer ([RFC 6901](https://www.rfc-editor.org/rfc/rfc6901)) between braces, `{/creditorName}`, to a member the schema defines whose values are bounded to 100 characters: a string whose `maxLength` is 100 or less, an `enum`, a `const`, a number, an integer, a boolean, or an array of those. A summary that names another member, a member the schema does not define, or more than 10, is refused with `oauth.authorization_details_display_invalid`. `{{` and `}}` write a brace.

**Changing a type** replaces its display and its schema; its type and resource server stay. A request is checked against the type as it is when it arrives; what a person already agreed to stays as agreed. **Removing a type** removes it from the allowed types of every client in the same transaction; a request that names it is refused from then on, tokens already issued keep it, and a later refresh or exchange leaves out the details of a type the tenant no longer has.

### The schema of a type

Hodor reads **a closed profile of JSON Schema draft 2020-12** with code of its own, in the domain, which fetches nothing and whose work is bounded ([Decision 0136](../../decisions/0136-rich-authorization-requests.md#hodors-own-reading-of-a-closed-profile-of-json-schema-2020-12)). A schema is checked when it is saved, and refused with `oauth.authorization_details_schema_invalid`, or `oauth.authorization_details_schema_unsupported` for a keyword outside the profile, each naming the place by a JSON pointer.

| Keyword | Rule |
|---|---|
| `$schema` | Absent, or exactly `https://json-schema.org/draft/2020-12/schema` |
| `type` | One of `object`, `array`, `string`, `number`, `integer`, `boolean` and `null`, or an array of them. The schema at the top is an `object` |
| `enum`, `const` | Values compared as JSON values: strings byte for byte, numbers by value |
| `properties`, `required` | As JSON Schema says. The schema at the top may not define `type`, which is Hodor's |
| `additionalProperties` | Only `false`. **Every object is closed**, whether it says so or not: a member the schema does not name is refused (the specification, section 5) |
| `items`, `minItems`, `maxItems`, `uniqueItems` | `items` is one schema for every element |
| `minLength`, `maxLength` | Counted in Unicode code points, as JSON Schema counts them |
| `pattern` | A regular expression of the `regex` crate, of at most 200 characters, whose compiled program is at most 256 kibibytes. Matching takes time linear in the text; a pattern the crate cannot compile, with a lookaround or a back-reference for example, is refused. Not anchored, as in JSON Schema: write `^` and `$` |
| `format` | `uri`, an absolute URI; `date` and `date-time`, as RFC 3339 writes them. Checked, not only noted. Any other format is refused |
| `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum` | For numbers and integers |
| `$defs`, `$ref` | `$ref` names only `#/$defs/<name>` of the same schema, at most 32 entries, without a cycle. Nothing is fetched, ever |
| `title`, `description`, `examples`, `$comment` | Accepted and ignored |

**Any other keyword is refused**, never ignored: `$id`, `$anchor`, `$dynamicRef`, `$vocabulary`, `allOf`, `anyOf`, `oneOf`, `not`, `if`, `then`, `else`, `patternProperties`, `propertyNames`, `unevaluatedProperties`, `unevaluatedItems`, `dependentRequired`, `dependentSchemas`, `prefixItems`, `contains` and every keyword JSON Schema does not define. Nested schemas are at most 16 deep, `$ref` followed, and define at most 200 properties in all.

A schema for the payment of the example:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["actions", "instructedAmount", "creditorName", "creditorAccount"],
  "properties": {
    "actions": { "type": "array", "minItems": 1, "items": { "enum": ["initiate", "status", "cancel"] } },
    "instructedAmount": {
      "type": "object",
      "required": ["currency", "amount"],
      "properties": {
        "currency": { "type": "string", "pattern": "^[A-Z]{3}$", "maxLength": 3 },
        "amount": { "type": "string", "pattern": "^[0-9]{1,12}\\.[0-9]{2}$", "maxLength": 15 }
      }
    },
    "creditorName": { "type": "string", "minLength": 1, "maxLength": 70 },
    "creditorAccount": {
      "type": "object",
      "required": ["iban"],
      "properties": { "iban": { "type": "string", "pattern": "^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$", "maxLength": 34 } }
    },
    "remittanceInformationUnstructured": { "type": "string", "maxLength": 140 }
  }
}
```

### Which types a client may ask for

A client has `authorization_details_types`, the types it may ask for, at most 20, each a type of the tenant, as it has the [scopes it may ask for](#scopes-a-client-may-ask-for); none unless an administrator gives them. A list that names a type the tenant does not have, or more than 20, is refused with `oauth.client_authorization_details_types_invalid`. A client that [registered itself](#the-registration-endpoint) cannot be given any: the registration endpoint refuses the metadata `authorization_details_types` with `invalid_client_metadata`, and an administrator gives a registered client none either.

### The parameter

`authorization_details` is read at the [authorization endpoint](#checking-the-request), from a [request object](#request-objects), a [pushed request](#pushed-authorization-requests) and a [request object at the client's address](#request-objects-at-a-clients-address) included; at the [device authorization endpoint](#the-device-authorization-endpoint); at the [backchannel authentication endpoint](#the-backchannel-authentication-endpoint); and at the token endpoint with `authorization_code`, `refresh_token` and [token exchange](#token-exchange).

**How it is written.** In a form or a query it is a string that holds a JSON array; in a request object or a [signed backchannel request](#signed-requests) it is a JSON array, and a string there is refused. It is given at most once.

**It is refused**, with `invalid_request`, with `client_credentials` and with [the JWT bearer grant](#the-jwt-bearer-grant), where no person agrees to anything here; at a poll of the device or backchannel grant, whose tokens carry what the person answered; and with a [response type](#response-types-of-a-client) that returns an access token through the browser.

**The checks**, in order; the first that fails is answered `invalid_authorization_details` (the specification, section 5), with an `error_description` that names the index of the detail, a JSON pointer to the member and the reason, never a value:

1. **Its size**: at most 8,192 bytes of JSON, as given or, in a request object, as Hodor writes it compactly.
2. **Its shape**: a JSON array of 1 to 10 objects, nested at most 10 deep, with no member named twice in one object, each with a `type` that is a string. A member named twice is found in a form or a query only: a request object's claims are read as JSON before its details are ([not built yet](#not-built-yet)).
3. **Its type**: a type of the tenant, and one of the client's `authorization_details_types`. An unknown type, another tenant's and a type the client may not ask for are answered alike.
4. **Its strings**: none holds a control character or one of Unicode's formatting characters, among them the marks that reverse the direction of text and the joiners that cannot be seen.
5. **Its schema**: the detail is valid against its type's schema, every object closed.

**Scopes and details are independent** (section 3.1). `scope` may be left out when `authorization_details` is given, unless the request needs `openid`, for a response type that returns an ID token. **The resource servers of the request** are those of its scopes and its `resource`, as [before](#checking-the-request), and the resource server of each detail's type: all of them become the audiences of its tokens. `resource` does not limit the details (section 3.2).

A request through the browser can be changed by the person's browser before it reaches Hodor (section 12). A client whose details must arrive as it wrote them pushes its request, or signs it in a request object, and compares the details of the token response with what it asked for.

### What the person is asked

**A request with details always asks the person**, a first-party application's included; a [consent](#consent) that stands never covers it, and `prompt=none` is answered `consent_required`. The person allows or denies the whole request. The same holds where the person answers a [device request](#the-device-page) or a [backchannel request on the account page](#on-the-account-page): the details are shown there as on the consent page. An [authentication device service](#through-an-authentication-device-service) reads them in the requests it lists, and shows them itself.

**For each detail** the page shows:

- **The type's name**, in the person's language, otherwise in English, and the resource server's name.
- **The summary**, in the same language, with each placeholder filled with the detail's value: text, quoted, in a style of its own that sets it apart from the page's words, never markup. An array's values are joined with commas; a member the detail does not hold is shown as "not given" in the person's language.
- **Folded under the summary**, every member the client sent, by its path, `/creditorAccount/iban`, and its value, as text.

The interaction interface gives the page each summary as a list of parts, words and values, so the page never parses a string ([what the request asks for](../../api/interaction-api.md#what-the-request-asks-for)). A value is the client's: it is shown where the administrator placed it and in the list, bounded by the schema and free of formatting characters, never as one of Hodor's sentences.

**What was agreed is kept** on the grant, in full, and in the consent history with the answer, in full. The consent that stands keeps scopes and audiences only, as before. **Erasing a person** removes their consent history and empties the details of their grants and refresh token families, which stay revoked until their own cleanup ([a person's data](identity.md#erasure)). The person's history on the account page names the types of each entry, not their values.

### In the tokens

- **The access token** carries `authorization_details`, the details whose type belongs to a resource server among its audiences ([the access token](#the-access-token)), exactly as agreed, written again by Hodor. A token without any carries no claim.
- **The token response** carries `authorization_details`, the access token's, whenever it has any (section 7): after a code, a refresh, an exchange, and a poll of the device and backchannel grants.
- **Introspection** answers `authorization_details` of an active access token: all of them to the client it was issued to, and to a resource server only those of its own types; for a refresh token, those of its grant ([introspection](#introspection)).
- **Never** in the ID token, at UserInfo, or in a [mapped claim](#names-a-mapper-may-not-use).
- **Nothing is added** to a detail at consent: Hodor enriches none (section 7.1).

### Narrowing

A request may ask for less than the person agreed to, never more. A requested detail is **covered** by an agreed detail when:

- they have the same `type` and the same member names;
- every string, number, boolean and null is equal: strings byte for byte, as section 12 asks, numbers by value;
- every object is covered member by member, by the same rule;
- every element of every array equals an element of the agreed array, and an empty array is covered only by an empty one.

So removing a whole detail, or values from an array, narrows; leaving a member out never does, since for some types a missing member means "any". The rule is the same for every type (section 6.1).

| Where | What `authorization_details` may ask | Refused with |
|---|---|---|
| A code's redemption | Details each covered by one of the grant's. The access token carries exactly those; without the parameter, every detail of the grant | `invalid_authorization_details` |
| A refresh | Details each covered by one of the family's, which are the grant's: the family keeps them all, so a later refresh can ask for all of them again, as for [scopes](#refresh-tokens). With `resource`, only the details of that resource server's types remain. A [retry](#a-retry-of-the-same-request) must ask for the same details as the move it repeats | `invalid_authorization_details` |
| Token exchange | Details each covered by one of the subject token's whose type belongs to the resource server of the audience asked and is allowed to the agent's client. Without the parameter, all of those | `invalid_authorization_details` |

Details of a type the tenant removed are left out of every token issued after it, whatever was agreed.

### Discovery

`authorization_details_types_supported` names every type of the tenant, ordered by type, and is left out when it has none (section 10). Discovery may be kept by caches for five minutes, so a new type may take that long to appear to a client that keeps it.

### Operations

| Use case | What it does |
|---|---|
| Register a type | On a resource server: its type, display and schema, all checked |
| Change a type | Replaces its display and schema, checked again |
| Remove a type | Removes it, and removes it from every client's allowed types |
| Read and list | A type, the types of a resource server |
| Check a detail | Checks one detail against a type, as a request would, and answers the first failure, or the summary in each language of the type. Changes nothing |

Administrators reach them through [the administration interface](../../api/admin-api.md#authorization-details-types), the console's page of a resource server and `hodor-cli resource-server` ([the command-line tool](#the-command-line-tool)), with `applications:read` and `applications:write`. Changes use optimistic locking, as for resource servers.

### Events

| Event type | When |
|---|---|
| `oauth.authorization_details_type_created`, `oauth.authorization_details_type_changed` | A type was registered or changed; carries the resource server, the type and the SHA-256 of its schema |
| `oauth.authorization_details_type_removed` | A type was removed; carries the resource server and the type |

`oauth.consent_given`, `oauth.consent_refused`, `oauth.device_authorization_approved`, `oauth.backchannel_authentication_approved`, `oauth.access_token_issued` and `oauth.token_exchanged` carry `authorization_details_types`, the types of their details, when there are any. **No event carries a detail's values**: a value may be an account number, and `oauth.consent_given` is offered to webhooks.

### Ports

| Port | Purpose |
|---|---|
| `AuthorizationDetailsTypeStore` | Store, change, remove and load the types of a resource server; find a type of the tenant by its identifier; list the tenant's types for discovery |

The checker of schemas and details is the domain's own: it needs no port.

### Storage

`oauth.authorization_details_type` (migration 0202), a tenant table under row-level security:

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `resource_server_id` | `uuid` | References `oauth.resource_server` with the tenant, so a type goes with its resource server |
| `type` | `text` | Unique in the tenant, compared byte for byte |
| `display` | `jsonb` | The name and summary of each language |
| `schema` | `jsonb` | The schema as saved |
| `created_at`, `updated_at`, `version` | | As for resource servers |

`oauth.client` gains `authorization_details_types` (`text[]`, empty unless given), in migration 0202.

Migration 0203 adds `authorization_details` (`jsonb`, null when there are none, an array otherwise) to `oauth.authorization_grant`, `oauth.consent_history`, `oauth.device_authorization` and `oauth.backchannel_authentication_request`, and `moved_authorization_details` to `oauth.refresh_token_family`, what its last move asked for, for a retry. A pending or pushed request in `oauth.authorization_request` needs no column: it keeps its checked `authorization_details` in its `request`, with every other parameter. A detail is kept as Hodor wrote it after checking it.

## Not built yet

| Item | Planned in |
|---|---|
| Telling a client of the ping or push mode that its request expired with no answer, the push error `expired_token`: a ping client learns it at its next poll, a push client is not told ([Decision 0101](../../decisions/0101-ping-and-push-notifications-from-the-worker.md)) | When a client needs it |
| The backchannel token delivery mode and the notification endpoint in the console's client screens: they are set through the administration interface, the command-line tool and the registration endpoint | With the console pages of clients |
| Listing notifications and sending a set-aside one again, from the administration interface | Not scheduled |
| Turning [session management](#session-management) on from the console: it is set through the administration interface and the command-line tool | With the console pages of the tenant's settings |
| Session management for a client whose page is not served over HTTPS: the iframe may be framed only by a page served over HTTPS ([Decision 0088](../../decisions/0088-session-management-as-built.md)) | Not planned |
| The iframe seeing at once a session that ends without the browser, by an administrator, a password reset, a directory or running out idle: it sees it at the browser's next authorization request or at the session's absolute end | Not planned: back-channel logout tells applications then ([Decision 0088](../../decisions/0088-session-management-as-built.md)) |
| A logout token when a session runs out by itself, idle or at its absolute end: only a session that is ended on purpose is told | When an application needs it ([Decision 0037](../../decisions/0037-back-channel-logout.md)) |
| Listing logout deliveries and delivering a set-aside one again, from the administration interface | Not scheduled |
| The back-channel logout address in the console's client screens: it is set through the administration interface and the command-line tool | Not scheduled |
| Sending the person back to the application when they choose to stay signed in at the logout question | When an application asks for it |
| `logout_hint`, which names who to sign out | Not used: a browser holds one session per tenant |
| An `id_token_hint` signed by a key that has left the tenant's key set: it is refused, and the application can send `client_id` instead, which asks the person | When it matters |
| An `id_token_hint` at the authorization endpoint signed by a key that has left the tenant's key set: it is refused with `invalid_request`, and the application can send its request without the hint | When it matters |
| Filling in the sign-in page from an `id_token_hint`, as from `login_hint`: the `sub` of a pairwise client names nobody the page could show | Not planned |
| `display=wap` | Not planned: the pages need a modern browser |
| Offering `oauth.backchannel_authentication_approved` and `…_denied` to webhooks, so that an authentication device service learns of an answer given on the account page: the request leaves its list | When a service needs it |
| An authentication device service that reports the methods the person used, rather than an assurance | Not planned: Hodor cannot check them ([Decision 0100](../../decisions/0100-approving-a-backchannel-authentication-request.md)) |
| The access token in the query at UserInfo ([RFC 6750, section 2.3](https://www.rfc-editor.org/rfc/rfc6750#section-2.3)) | Not planned: an address with a token ends up in logs and histories |
| The default max age, default assurance levels and requiring the time of the sign-in from the command-line tool and the console: the administration interface sets them | With the console pages of clients |
| Filling in the registration page's address from `login_hint` when an application sends `prompt=create` | When an application asks for it |
| The metadata at the address RFC 8414 prefers for an issuer with a path, `/.well-known/oauth-authorization-server/tenants/{slug}`: it is outside the tenant's addresses, so only the address after the issuer is served | When a client needs it |
| More than one `resource` in a refresh or client credentials request: a parameter may be given once | With resource indicators given more than once at the token endpoint |
| Client assertions, request objects and JWT-SVIDs signed with `ES384` or `EdDSA`, which client keys on P-384 and Ed25519 would need. The kernel's signature checking covers `EdDSA` since Issue-130, for the tenant's own signatures; no header of another's is read as `EdDSA` yet | When a client needs it; `ES384` when the kernel's signature checking covers it |
| Choosing a client's ID token and UserInfo algorithms from the console | With the console pages of clients |
| A claim in more than one language, asked with a language tag such as `name#fr` or chosen by `claims_locales`: a person's claims have one language each | When a tenant needs claims in several languages |
| The `value` and `values` of a claim of the `claims` parameter checked against the person's, but for `acr` and `sub` | Not planned: OpenID Connect leaves it to the provider, and the client checks what it gets |
| A page where a person sees the history of their consents | The account console, Phase 2 |
| Keeping a request object fetched from a client's address, to fetch it less often | Not planned: it is fetched for each request ([Decision 0045](../../decisions/0045-request-objects-and-pushed-requests.md)) |
| Request object addresses from the console | With the console pages of clients |
| FAPI 1.0 Advanced as a [security profile](#security-profiles) | 0.6.0, [Milestone 18](../../product/epics.md#milestone-18-fapi-20-message-signing-and-fapi-10-advanced) |
| A tenant's default security profile for the clients made after it ([Decision 0052](../../decisions/0052-security-profiles.md)) | When a tenant asks for it |
| A security profile chosen at the registration endpoint: a client that registers itself is never held to one, and an administrator may hold it to one afterwards ([Decision 0102](../../decisions/0102-finishing-dpop-security-profiles-and-encryption.md#a-security-profile-is-never-chosen-at-the-registration-endpoint)) | With the registration of FAPI ecosystems, when a tenant needs it |
| The tenant's life of a pushed request from the console: the client's form sets whether it requires pushed requests | With the console pages of the tenant's settings |
| Signing keys at the key set address of a client that uses neither `private_key_jwt` nor `self_signed_tls_client_auth`, to sign its request objects: only its keys of `use` `enc` are read there | When a client needs it |
| The key set address in the console's client screens: it is set through the administration interface and the command-line tool | With the console pages of clients |
| One kept key set for every server of an installation, so that a burst of unknown `kid` values causes one fetch a minute in all: each server keeps its own | Not planned ([Decision 0079](../../decisions/0079-keys-at-a-client-s-address-kept-in-memory.md)) |
| `exp`, `nbf` and `jti` required in a request object, and its `jti` remembered | 0.6.0, with [security profiles](../../decisions/0052-security-profiles.md) |
| Choosing a client's request object algorithm from the console | With the console pages of clients |
| Fetching a sector identifier address again after the client was saved | Not planned: only its host is used ([Decision 0040](../../decisions/0040-pairwise-subjects.md)) |
| Finding a person by a pairwise identifier outside a token's record, for the Authorization API or a resource server | Not planned: it would undo what the identifier hides ([Decision 0040](../../decisions/0040-pairwise-subjects.md)) |
| Replacing a client's registration access token at a read, or from the administration interface when it is thought stolen: a change replaces it, and an administrator disables the client | When a tenant needs it ([Decision 0084](../../decisions/0084-managing-a-registration.md)) |
| Managing a registration made before Issue-134, which holds no registration access token | Not planned: its administrator manages it as any client |
| Keeping the signing keys of a client that uses neither `private_key_jwt` nor `self_signed_tls_client_auth`, to check its signed request objects: a registration's `jwks` keeps only its keys of `use` `enc` for such a client | 0.5.0, with the Dynamic plan, Issue-137 |
| Removing a client from the administration interface: an administrator disables it; only a registered client removes itself | Not scheduled |
| A software statement sent with a change of a registration (RFC 7592): a change that carries one is refused with `unapproved_software_statement` | When a tenant needs it, by [the rules of a statement](#when-a-software-statement-is-accepted) |
| `contacts`, `software_id` and `software_version` of a registration, and members with a language tag: ignored, and left out of the answer | When a client needs them |
| Setting a client's application type, addresses a person is shown and login initiation address through the administration interface, the command-line tool or the console: only a registration sets them; the administration interface and the console's page of the client show them | Not scheduled |
| The settings of client registration and initial access tokens in the admin console: they are set through the administration interface and the command-line tool | With the console pages of clients |
| An initial access token with a policy of its own, narrower than the tenant's, and a policy of its own for open registration | When a tenant needs it ([Decision 0075](../../decisions/0075-the-registration-settings-of-a-tenant.md)) |
| Limits of the policy per member of an address, such as hosts for redirect addresses apart from hosts for `jwks_uri` | When a tenant needs it ([Decision 0075](../../decisions/0075-the-registration-settings-of-a-tenant.md)) |
| The cleanup job removing initial access tokens some time after they ended, as it removes API keys | When tenants hold many |
| The worker removing a registered client that has not been used for a token in 90 days, when the tenant chooses so | Not scheduled ([Decision 0049](../../decisions/0049-dynamic-client-registration.md#bounds)) |
| Claims mapped from custom attributes of a person, and from what SCIM keeps of them, such as the department | With custom attributes in the identity context |
| Managing claim mappers from the admin console | With the console pages of clients |
| Opaque access tokens chosen per client | Not planned for 0.2.0 |
| A page where a person chooses which of their organizations to sign in for, when the client names none | When a client needs it; the client names the organization |
| The organization's name on the consent page | With the organization's branding |
| Accepting any port for a loopback redirect address, which RFC 8252 suggests | Not planned: exact equality is kept |
| Prefix matches of SPIFFE identifiers, `spiffe://…/*`, which the draft allows | Not planned for 0.4.0 ([Decision 0029](../../decisions/0029-hodor-in-a-service-mesh.md#alternatives-considered)) |
| A JWT-SVID or a forwarded identity without `client_id`, its SPIFFE identifier taken as the client identifier | Not planned: Hodor's client identifiers are never SPIFFE identifiers ([Decision 0055](../../decisions/0055-spiffe-jwt-client-authentication.md)) |
| JWT-SVIDs signed with `ES384`, `ES512`, `RS384`, `RS512`, `PS384` or `PS512`, which a bundle may hold keys for | When the kernel's signature checking covers them |
| The client metadata `spiffe_id` and `spiffe_bundle_endpoint` of a client that registers itself or publishes a Client ID Metadata Document, and a bundle a client brings: a registration never binds a workload's identity, and ignores both | Not scheduled |
| A client of an agent proving who it is with a JWT-SVID | When an agent needs it ([Decision 0055](../../decisions/0055-spiffe-jwt-client-authentication.md)) |
| `tls_client_auth` bound to a subject's distinguished name, an IP address or an email address, which RFC 8705 also names | When a client needs one |
| Intermediates that constrain URIs; an authority of the bundle that does is read ([Decision 0062](../../decisions/0062-the-certificate-authority-of-a-tenant.md)) | Not scheduled: the intermediates the tenant's authority signs carry none ([Decision 0071](../../decisions/0071-signing-intermediates.md)) |
| Binding a token to a certificate whose names Envoy forwards without `Hash`, or to a Linkerd identity: there is no certificate to bind it to | Not planned |
| `spiffe_wit`, the draft's workload identity tokens | Not scheduled |
| The response types that return an access token through the browser, `token`, `id_token token`, `code token` and `code id_token token`, for a client an administrator marks | 0.5.0, [Issue-128](../../product/epics.md#slice-response-types-and-modes-epic-10) ([Decision 0046](../../decisions/0046-responses-through-the-browser.md)) |
| The response modes of JWT Secured Authorization Response Mode | 0.6.0, [Milestone 18](../../product/epics.md#milestone-18-fapi-20-message-signing-and-fapi-10-advanced) |
| Response types in the console's client screens: they are set through the administration interface and the command-line tool | With the console pages of clients |
| A backchannel authentication request whose `id_token_hint` was issued to a pairwise client: the `sub` names nobody Hodor can find, and the request is answered `unknown_user_id` | When a client needs it |
| A `login_hint_token` naming the person by a telephone number, or in any format of RFC 9493 but `email`: a person has no other identifier Hodor finds them by | With telephone numbers as identifiers |
| `user_code` in backchannel authentication | Not planned |
| The device authorization grant at the registration endpoint: a client that registers itself cannot ask for it, and the registration policy cannot allow it | When a client that registers itself needs it ([Decision 0128](../../decisions/0128-the-device-authorization-grant.md)) |
| A tenant's own life of a device request and interval between polls: they are 600 and 5 seconds everywhere | When a tenant needs them |
| The JWT bearer grant at the registration endpoint: a client that registers itself cannot ask for it, and the registration policy cannot allow it | Not planned ([Decision 0133](../../decisions/0133-the-jwt-bearer-grant.md)) |
| Issuers of assertions in the admin console: they are managed through the administration interface and the command-line tool; the console offers the grant on a client's form | With the console pages of clients |
| An assertion whose `sub` is an email address or a username | Not planned: a person is found by their identifier or a link's subject only ([Decision 0133](../../decisions/0133-the-jwt-bearer-grant.md)) |
| An assertion with several audiences, or without `iat` or `jti` | Not planned ([Decision 0133](../../decisions/0133-the-jwt-bearer-grant.md)) |
| Assertions signed with `ES384` or `EdDSA`, encrypted assertions, and SAML 2.0 assertions as a grant ([RFC 7522](https://www.rfc-editor.org/rfc/rfc7522)) | When a tenant needs them |
| The Identity Assertion JWT Authorization Grant, assertions typed `oauth-id-jag+jwt` from a person's enterprise identity provider, an Internet-Draft | When it is a standard and a tenant needs it |
| A limit of requests per issuer of assertions | When a tenant needs it |
| The device page at a shorter address than `/tenants/{slug}/account/device`, for a person who types it | When a tenant needs it |
| The backchannel authentication policy and a client's backchannel settings in the admin console: they are set through the administration interface and the command-line tool; the console offers the grant | With the console pages of clients and of the tenant's settings |
| DPoP, security profiles for FAPI, and encryption | 0.6.0, [Milestones 17 to 19](../../product/epics.md#milestone-17-fapi-20-security-profile) ([Decision 0044](../../decisions/0044-what-0.5.0-and-0.6.0-hold.md)) |
| A member named twice in one object of `authorization_details` inside a request object or a signed backchannel request: the object's claims are read as JSON before the details are, so the details never see the member twice. The parameter in a form or a query is refused | When a client needs it |
| A person allowing some details of a request and denying others: the whole request is allowed or denied | Not planned ([Decision 0136](../../decisions/0136-rich-authorization-requests.md#alternatives-considered)) |
| Enriching a detail at consent, such as with the accounts a person chooses, and comparing details by a rule of their type rather than Hodor's one rule | Not scheduled: it needs code of the type's own, which plugins ([Milestone 33](../../product/epics.md#milestone-33-plugins)) may bring |
| Authorization details with `client_credentials`, granted by a client to itself | When a type can say that it may be granted without a person |
| The client metadata `authorization_details_types` at the registration endpoint: it is refused | When a client that registers itself needs a type |
| JSON Schema keywords outside [Hodor's profile](#the-schema-of-a-type), such as `oneOf` or `patternProperties` | When a type needs one that its schema cannot be written without |
| Remembering details in the consent that stands, so that a request with the same details is not asked again | Not planned: a type that should be remembered is a scope |
