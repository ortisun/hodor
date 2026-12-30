# The SAML attack corpus

[Decision 0014](../decisions/0014-saml-deferred-with-spike.md) asks for the attacks on a SAML service provider to be written down, as tests, before any feature code. This page is that list. Each case is a SAML response that must be refused, with the reason it must give; none may be removed or weakened to make an implementation pass.

The corpus covers responses Hodor receives as a **service provider** and responses Hodor signs as an **identity provider**. See the [SAML threat model](threat-model.md#saml) and the [review guide](saml-review.md) for the related controls and tests in both roles. The inbound checks are listed in [the federation context](../architecture/contexts/federation.md#checking-the-response).

## Where the tests are

Run `cargo test --locked -p hodor-saml --test corpus`. The suite in `crates/saml/tests/corpus.rs` runs the same 53 cases in `corpus/cases.rs` against both profiles. The inbound verifier still requires exactly one signature under [Decision 0019](../decisions/0019-saml-signature-verification.md). The test-only verifier used by `corpus/issued.rs` requires signatures on both the response and its assertion and verifies them in the same document. The HMAC fixture and the short RSA certificate check are separate inbound tests.

Four cases concern the browser session and sign-in state. Run `cargo test --locked -p hodor-protocol-http --test federated_sign_in` for `in-response-to-other-browser`, `in-response-to-used`, `relay-state-address` and `relay-state-handed-to-victim`.

## How the cases are made

Positive controls check that the verifier accepts a good response for the expected issuer, audience, destination, request and time. Inbound controls cover each signature placement, RSA and elliptic curve keys. For the identity provider, the suite uses Hodor's production response writer with a test key. It also checks the unchanged response against a different audience, destination, issuer, request and time. [Independent checks with xmlsec1 and browser clients](../development/test-environments.md#hodor-as-the-saml-identity-provider) cover both initiation directions.

Changes made after signing start from a valid response. Cases that need invalid content covered by a valid signature start from a draft signed for the corresponding profile. Each profile also accepts the unchanged draft. Cases involving unsupported algorithms or transforms change their names after signing because the signing library refuses to produce them.

A test checks the **reason**, not only the refusal: a case refused for the wrong reason is a case not understood. The reasons are fixed names, recorded as `federation.sign_in_refused`.

## Signature wrapping and parser differentials

The family behind most SAML bypasses: the signature is checked on one element, and the data is read from another. The rule against all of them is one rule: **the assertion whose values are used is the very element the signature was checked on**, found once, in one parsed tree.

| Case | The change | Refused because | Reason |
|---|---|---|---|
| `wrapping-assertion-sibling` | A second, unsigned assertion naming another subject is added beside the signed one | Two assertions | `wrapping` |
| `wrapping-assertion-before` | The same, the forged assertion first | Two assertions | `wrapping` |
| `wrapping-in-extensions` | The signed assertion is moved into `samlp:Extensions`, a forged one takes its place | Two assertions; the one read would not be the one signed | `wrapping` |
| `wrapping-in-object` | The signed assertion is moved inside `ds:Signature/ds:Object`, a forged one takes its place | Two assertions | `wrapping` |
| `wrapping-response-signature` | The original assertion in a signed response is moved to an extension and replaced with an unsigned one | Two assertions | `wrapping` |
| `two-signatures` | An existing signature is duplicated | More signatures than the profile permits | `wrapping` |
| `duplicate-id` | A second element carries the `ID` the reference names | Duplicate identifiers | `duplicate_identifier` |
| `id-in-another-namespace` | A second element carries the same value in an `ID` attribute of another namespace, which `xml-sec` also takes as an identifier | Duplicate identifiers | `duplicate_identifier` |
| `percent-encoded-identifier` | The signed assertion's `ID` is `%5Fresponse-4f1d`; `xml-sec` decodes the reference `#%5Fresponse-4f1d` and finds the response | Only plain names are identifiers | `reference` |
| `id-attribute-case` | The signed assertion carries `id` instead of `ID` | The reference resolves to no element that Hodor reads | `reference` |
| `reference-empty-uri` | The reference's `URI` is empty, which means the whole document | The reference must name the signed element | `reference` |
| `reference-xpointer` | The reference uses an `xpointer` expression | Only a plain `#ID` reference is accepted | `reference` |
| `two-references` | The signature has two references | Exactly one reference | `reference` |
| `namespace-redefinition` | The prefix `saml` is declared again, to another namespace, on the `Subject` inside the signed assertion, so the element is no longer a SAML one | The assertion holds an element that is not SAML | `structure` |
| `comment-in-name-id` | `<NameID>ana@example.com<!---->.evil.example</NameID>`, signed after the comment was added | No comments anywhere | `comment` |
| `doctype` | The response carries a `DOCTYPE` | No document type declarations at all | `document_type` |
| `external-entity` | The `DOCTYPE` declares an external entity | No document type declarations at all | `document_type` |
| `entity-expansion` | Nested entities that expand to gigabytes | No document type declarations at all | `document_type` |
| `processing-instruction` | A processing instruction inside the assertion | No processing instructions anywhere | `processing_instruction` |
| `oversized` | The response is larger than 256 kibibytes | Size | `size` |
| `deeply-nested` | Elements nested 1,000 deep | Depth | `depth` |
| `namespace-flood` | Twenty nested elements that each declare four prefixes, around two thousand empty elements, all within the size limit | Too many namespace prefixes in scope: parsing work grows with elements times prefixes | `size` |
| `node-flood` | Ten thousand empty elements, within the size limit | Too many nodes | `size` |
| `not-base64` | The posted value is not base64 | Not a response | `malformed` |

One case is not refused, and its test says why:

| Case | The change | What happens |
|---|---|---|
| `entity-in-name-id` | After signing `ana@example.com`, the subject is written `ana&#64;example.com` | Accepted, and read as `ana@example.com`: a character reference is the same text to the signature and to Hodor, because both read the one parsed tree. The parser-differential bugs of other libraries came from two parsers reading the same bytes differently; `xml-sec` reads every document with two parsers and refuses it when they disagree (`malformed`) |

## Signatures that do not hold

| Case | The change | Refused because | Reason |
|---|---|---|---|
| `unsigned` | No signature anywhere | A signed assertion is required | `unsigned` |
| `signature-removed` | The good response with its signature element removed | A signed assertion is required | `unsigned` |
| `signature-value-changed` | One bit of the signature value flipped | Signature | `signature` |
| `digest-changed` | One bit of the digest flipped | Signature: the digest is part of what is signed | `signature` |
| `subject-changed` | The subject changed after signing | Digest | `digest` |
| `attribute-added` | An attribute added to the assertion after signing | Digest | `digest` |
| `other-key` | Signed by a key that is not the identity provider's | Not the identity provider's key | `signature` |
| `key-in-message` | Signed by an unknown key that the response carries itself in `ds:KeyInfo` | Keys in the message are never used; only the configured certificate's is | `signature` |
| `sha1-digest` | Digest with SHA-1 | Weak algorithm | `algorithm` |
| `sha1-signature` | `rsa-sha1` | Weak algorithm | `algorithm` |
| `hmac-signature` | `hmac-sha256`, keyed with the public certificate | Not an accepted algorithm | `algorithm` |
| `algorithm-key-mismatch` | `ecdsa-sha256` named, the configured key is RSA | The algorithm must match the key | `algorithm` |
| `unknown-transform` | A transform other than enveloped signature and exclusive canonicalization | Transform not accepted | `transform` |
| `xslt-transform` | An XSLT transform | Transform not accepted | `transform` |
| `short-rsa-key` | An identity provider certificate with an RSA key of 1024 bits | Key too short: the certificate is refused when it is configured, so no response is ever checked with it | `key_too_short` |

## Wrong place, wrong time, wrong request

| Case | The change | Refused because | Reason |
|---|---|---|---|
| `audience-other` | `AudienceRestriction` names another service provider | Audience | `audience` |
| `audience-missing` | No `AudienceRestriction` | Audience | `audience` |
| `destination-other` | `Destination` is another address | Destination | `destination` |
| `destination-missing` | No `Destination` | Destination | `destination` |
| `recipient-other` | `SubjectConfirmationData/@Recipient` is another address | Recipient | `recipient` |
| `issuer-other` | `Issuer` is another identity provider | Issuer | `issuer` |
| `in-response-to-unknown` | `InResponseTo` names a request this service provider never made | Request | `request` |
| `in-response-to-other-browser` | `InResponseTo` names a request made for another browser's sign-in | Request: checked against the request of the sign-in that finishes | `request` |
| `in-response-to-used` | The same response presented a second time | The pending authorization that held the request was taken the first time | `no_pending_authorization` |
| `unsolicited` | No `InResponseTo` at all | Responses not asked for are refused | `unsolicited` |
| `relay-state-handed-to-victim` | An attacker starts a sign-in and sends the address at the identity provider, with its relay state, to a victim signed in there; the victim's browser posts the victim's response, and the attacker finishes their own sign-in with it | The browser that finishes must be the one that carried the response: it holds the receipt, the attacker does not | `receipt_mismatch` |
| `expired` | `NotOnOrAfter` has passed, beyond one minute of clock difference | Time | `time` |
| `not-yet-valid` | `NotBefore` is in the future, beyond one minute | Time | `time` |
| `confirmation-expired` | `SubjectConfirmationData/@NotOnOrAfter` has passed | Time | `time` |
| `status-not-success` | `StatusCode` is not `Success`, with a signed assertion inside anyway | Status | `status` |
| `bearer-missing` | No `SubjectConfirmation` with the bearer method | Confirmation | `confirmation` |
| `transient-name-id` | The `NameID` format is `transient` | A subject that changes every time cannot be linked | `subject` |
| `relay-state-address` | `RelayState` is an address to go to | `RelayState` is an opaque reference to the sign-in, never an address: it is never written into Hodor's answer, and no pending authorization has it as its state, so nothing is kept and the sign-in finds no response | `no_response` |

## Encrypted assertions

The [encrypted profile](../architecture/contexts/federation.md#saml-encryption) in `crates/saml/tests/corpus.rs` exercises the service provider with an RSA recipient and a separate provider signing key. The original shared case still checks that an empty encrypted envelope cannot be accepted. The person sees the usual refusal for every failure.

| Case | Expected result |
|---|---|
| `signed_then_encrypted` | Accept a signed assertion encrypted whole, an encrypted NameID, an encrypted attribute or both fields together. Recover the exact identifiers and email |
| `signature_covers_the_encrypted_elements` | Accept a signed response covering an encrypted assertion or a signed assertion covering encrypted fields. Reject a changed signature with `encrypted` |
| `encrypted-assertion` | Reject the incomplete container with `encrypted` |
| `too_many_fields_are_refused_before_opening_any_key` | Refuse 17 encrypted fields before any private-key operation |
| `only_the_encrypted_profile_is_accepted` | Reject nested encryption, another key, RSA v1.5, AES-CBC, AES-128-GCM, MGF1-SHA1, retrieval and cipher references, altered ciphertext, wrong placement, another assertion, a changed subject, a different signer or a different request with `encrypted` |
| `encryption_does_not_replace_a_valid_signature_or_audience` | Reject missing or multiple signatures, wrong audience, expiry and a request mismatch with `encrypted` |

Run `cargo test --locked -p hodor-saml --test issuer -- --include-ignored` with `xmlsec1` installed. The independent consumer verifies the response, decrypts the assertion and verifies the inner signature. The server's `cross_tenant` tests also cover a different tenant's key, receipt handling, rotation during a sign-in and logout after the encrypted sign-in.

## What a refusal looks like

Every case is refused with one error for the person, the same as any refused sign-in through a provider. The reason is recorded as `federation.sign_in_refused`.

## Samples that must be accepted

Real identity providers sign in their own ways, and a service provider that refuses them is of no use. Responses shaped as the identity providers of the [recipes](../architecture/contexts/federation.md#recipes) send them must be accepted: Microsoft Entra ID, Okta, Active Directory Federation Services, Keycloak, Shibboleth. They are tests in `crates/saml/tests/samples.rs`, beside one with an RSA-PSS signature.

**None of them is a real response yet.** Each is built by the test to the shape its identity provider is documented and known to send (which element is signed, the namespace prefixes or a default namespace, the list of namespaces that exclusive canonicalization keeps, typed attribute values, line breaks and indentation, base64 in lines) and signed with a key the test holds. A real response, with its certificate, replaces each one as it is had, and the progress page says which are still shapes.
