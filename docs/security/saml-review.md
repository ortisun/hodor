# Reviewing SAML in Hodor

Use this guide to check a specific revision of both browser sign-on roles, single logout, encryption and the parts of `xml-sec` Hodor calls. Start with the [SAML threats and remaining exposure](threat-model.md#saml), the [attack corpus](saml-attack-corpus.md) and [Decision 0019](../decisions/0019-saml-signature-verification.md). The decision records the initial design. Use the checked-out lockfile and source for the current implementation.

The review includes registration, tenant routing, keys, browser state and persistence through session creation or revocation. General assessment of other protocols, unused library features, peer implementations and the production network falls outside this scope. Follow shared code wherever it determines a SAML result. [Decision 0097](../decisions/0097-what-0.7.0-to-1.0.0-hold.md#what-only-the-owner-can-do) assigns commissioning and payment to the owner.

## Establish the revision

Run from a clean checkout on an isolated development machine with the [local toolchain and Docker](../development/local-setup.md). Use synthetic accounts and no production settings. Record the output before starting.

```bash
git rev-parse HEAD
git status --short
rustc -Vv
cargo tree --locked -p hodor-saml -e features -i xml-sec
```

Check `Cargo.toml`, `crates/saml/Cargo.toml` and `Cargo.lock`. The current dependency is `xml-sec` 0.11.0 with default features off and `std`, `xmldsig`, `rustcrypto`, `xml-backend-differential` and `xmldsig-sign` selected. Locate its exact source through the `manifest_path` for `xml-sec` in `cargo metadata --locked --format-version 1`. XML Encryption uses Hodor's separate element and key handling.

Follow the calls into the locked library from `crates/saml/src/response.rs` (`compile_profile`, `parse` and `verify_signatures`), `binding.rs`, `metadata.rs` and `idp.rs`. Use these starting points under the dependency's `src/` directory.

| Check | Library entry points |
|---|---|
| Compiled `SecureSaml` policy, limits and provider | `api.rs`, `policy.rs`, `policy/profiles.rs`, `hard_limits.rs`, `provider.rs` |
| Parser agreement and identity of the document and nodes | `document.rs`, `parser_roxmltree/lib.rs`, `parser_xmloxide/lib.rs` |
| References, transforms and canonicalization | `xmldsig/parse.rs`, `xmldsig/uri.rs`, `xmldsig/transforms.rs`, `c14n/mod.rs`, `c14n/ns_exclusive.rs` |
| Verification evidence, selected keys and signing | `xmldsig/verify.rs`, `xmldsig/keys.rs`, `xmldsig/sign.rs`, `xmldsig/signing_key.rs` |

## Run a disposable deployment

```bash
SAML_REVIEW_SECONDS=900 cargo test --locked -p hodor-server --test cross_tenant \
  saml_review_deployment -- --ignored --exact --nocapture
```

The test in `apps/hodor-server/tests/cross_tenant.rs` starts PostgreSQL with migrations and the real server binary. See `crates/adapters-postgres/src/testing.rs` and `apps/hodor-server/tests/support/mod.rs`. It creates Acme and Globex, registers Books and Corp in Acme, checks both metadata documents, signs in a synthetic user and checks the launch consent page before holding the server open.

Open the two printed loopback URLs in a separate terminal or browser. Check that the IdP descriptor advertises the tenant signing key and sign-on endpoint and that the SP descriptor names the Corp consumer and encryption key. The logical issuer uses `http://localhost:8080`. The listener uses a random port. Use the printed addresses for inspection. The test session stays in the harness. Books and Corp are registrations with example addresses. Use the browser tests below for complete exchanges.

Let the timer expire to drop the server and database. The default is zero seconds for automated checks, with a maximum of one hour. Keep this environment private. The test root key and development fixtures are public. The harness does not exercise public DNS or TLS termination.

## Trace the checks

Paths in the first table are relative to `crates/saml/src/`. Start at `lib.rs` for the production exports. Only the test feature exposes `testing.rs` and the two-signature verifier for issued responses.

| Boundary | Files and checks | Tests under `crates/saml/tests/` |
|---|---|---|
| Incoming login, threats 01–09 | `request.rs`, `response.rs`, `names.rs`, `text.rs`, `key.rs`, `refusal.rs`. Follow [each check in order](../architecture/contexts/federation.md#checking-the-response) from size and parse limits to the exact signed element, peer pin, subject, audience, times and both request references | `corpus.rs`, `corpus/cases.rs`, `samples.rs`, `roundtrip.rs` |
| Issuance, threats 04–11 | `binding.rs`, `idp.rs`. Check Redirect encoding and POST root coverage, destination, NameID, request correlation, expiration, signatures and attribute encoding | `binding.rs`, `issuer.rs`, `corpus/issued.rs` with the shared cases, `roundtrip.rs` |
| Logout, threat 12 | `logout.rs`, `binding.rs`. Check the authenticated Redirect fields, freshness, destination and session identifiers | `binding.rs` and the server logout tests |
| Encryption, threat 13 | `encryption.rs`, `response.rs`, `idp.rs`. Follow [the encryption profile](../architecture/contexts/federation.md#saml-encryption), element placement, pinned recipient, both signature orders and the common refusal | `corpus.rs` encryption module and `issuer.rs` |
| Metadata, threat 14 | `metadata.rs`, `idp.rs`, `key.rs`. Compare imported and manual registrations, published endpoints, signing and encryption keys | In-module tests, administration and server tests |

For the surrounding controls use the following paths relative to the checkout. Trace a request from the route through its domain operation and database transaction. Check which tenant and host are in effect at each step.

| Check | Implementation |
|---|---|
| Wiring, host resolution and limits | `apps/hodor-server/src/main.rs` and `crates/protocol-http/src/` files `lib.rs`, `server.rs`, `address.rs`, `tenant.rs`, `request_limits.rs` |
| [Administration](../api/admin-api.md#saml-clients), metadata import, mapping and pin rotation | `crates/protocol-http/src/admin.rs`, `admin/applications.rs` in the same directory, `crates/oauth/src/domain/application.rs`, `crates/federation/src/domain/provider.rs` and `crates/federation/src/application/service.rs` |
| One-time state, receipt, browser binding, account linking and logout association | `crates/protocol-http/src/interaction.rs`, `crates/federation/src/domain/pending_authorization.rs` and `crates/federation/src/application/` files `address.rs`, `saml.rs`, `sign_in.rs`, `sign_in/logout.rs` |
| [Session, consent and release](../architecture/contexts/federation.md#launch-and-consent) | `crates/protocol-http/src/saml_idp.rs` and `crates/oauth/src/application/` files `service/saml.rs`, `ports.rs`, `claim_mapper.rs`, `pairwise.rs`. Recheck current session, application version, pins, request consumption and permitted attributes |
| [Logout in both roles](../architecture/contexts/federation.md#saml-single-logout) | `crates/protocol-http/src/` files `saml_logout.rs`, `logout.rs`, `signed_out.rs` and `crates/oauth/src/application/frontchannel.rs`. Distinguish local revocation from best-effort notification |
| Key selection, rotation and sealed data | `crates/keys/src/application/` files `service.rs`, `providers.rs`, `ports.rs`, `secret_box.rs`, plus `crates/keys/src/domain/rotation.rs` and `crates/adapters-crypto/src/` files `keys.rs`, `encryption.rs` |
| Tenant isolation, atomic claims, retention and erasure | `crates/adapters-postgres/src/` files `federation.rs`, `oauth.rs`, `resealing.rs`, `erasure.rs`. Read migrations 0020 and 0022 for inbound state and 0210 through 0218 for clients, release, consent, pins, logout, resealing and encryption |

## Reproduce the checks

Install `xmlsec1` 1.3.14 for the two independent issuer tests. They use the public development fixtures under `deploy/dev-saml-provider/`. Never trust those fixtures outside the tests.

```bash
cargo test --locked -p hodor-saml -- --include-ignored
cargo test --locked -p hodor-protocol-http --test admin --test federated_sign_in --test interaction
cargo test --locked -p hodor-federation --test service --test lifecycle --test routing
cargo test --locked -p hodor-adapters-postgres --test federation saml
cargo test --locked -p hodor-adapters-postgres --test erasure --test secrets_at_rest --test schema_rules -- --test-threads=2
cargo test --locked -p hodor-cli --test provider_commands saml
cargo test --locked -p hodor-server --test cross_tenant saml_ -- --test-threads=2
```

Each `--test` names a file under the package's `tests/` directory. Keep the full `federated_sign_in.rs` suite. The browser, relay and receipt cases include names without `saml`. Match each [corpus case](saml-attack-corpus.md#where-the-tests-are) to its expected refusal reason and require the positive controls to pass. The server suite covers tenant isolation, consent, subject and attribute release, rotation, encryption and session revocation.

Run the [browser interoperability tests](../development/test-environments.md#hodor-as-the-saml-identity-provider) with the ignored tests enabled. Inspect `deploy/test-environment/saml/service-provider.mjs`, `identity-provider.mjs`, `peers.mjs` and `simple/` for the local routing, test certificates and assertions. For the other direction use the [separate Keycloak lab](../development/test-environments.md#saml-with-keycloak) on a fresh machine, with `lab.py`, `compose.yaml`, `hodor-realm.json` and `check.mjs` in that directory. The hosted sign-in test is `frontend/auth-ui/browser-tests/saml.spec.ts` with `stack.ts` and `deploy/dev-saml-provider/saml-provider.mjs`.

## Nightly evidence and handoff

`.github/workflows/saml-review.yml` schedules **Nightly SAML checks** for 05:37 UTC daily on the default branch and supports manual runs. It runs the ordinary crate tests, the fixed corpus and two properties with 1,024 generated valid inputs each. The properties exercise Hodor's parsing, signing and verification through the locked XML library. They check the decoded fields. Test keys are fresh, so signatures can differ on replay. The other jobs exercise Keycloak with the built image and run the [demonstration](../development/test-environments.md#demonstrating-the-saml-flows) against its extracted server. Review all three job outcomes and record whether the independent XML tests ran. Selected pull requests also run this workflow.

Record the UTC date, revision, toolchain, dependency features, run URL, result, seed and case count. Use the summary's command on the same revision to replay the generated inputs. A rerun keeps the run ID as seed. Keep the original failure record even after a successful rerun.

Treat a missed run, failure or skipped required check as missing evidence. Record the affected control, expected and observed results, owner, disposition, fix revision and successful retest privately. Exclude raw assertions, identifiers, cookies, receipts, private keys and credentials from shared reports. Give the owner a list of untested paths and unresolved findings with the evidence.

**Open acceptance criteria.** Valid-message generation and fixed regression cases provide functional coverage. The separate adversarial fuzzing requirement in [Issue-202](../product/epics.md#milestone-28-the-saml-identity-provider) remains open. Verify scheduled history and the disposition of every finding before closing the issue. Independent review and its conclusions require separate evidence.
