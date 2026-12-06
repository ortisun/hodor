# hodor-federation domain

## Overview

The domain model of the federation context (`mod.rs`): the identity providers a tenant trusts, the links that say which external identity belongs to which user, the pending authorization a sign-in keeps while the person is away at a provider, and the events the context announces. Every module is `pub(crate)`. Other crates reach these types only through `hodor_federation::api`, which re-exports them (`crates/federation/src/lib.rs`).

## Interface

Each type below is re-exported in `hodor_federation::api` unless marked crate-private.

- `provider.rs`
  - `ProviderId` is the identifier of an identity provider, declared with `hodor_kernel::define_id!`.
  - `Alias` is the name of a provider in addresses, and it never changes. `parse(value)` checks it and `as_str()` returns it.
  - `ProviderKind` has the variants `OpenIdConnect`, `GitHub`, `Ldap` and `Saml`. `as_str()` returns `openid_connect`, `github`, `ldap` or `saml`, and `from_stored(value)` reads those names back.
  - `ProviderStatus` has the variants `Enabled` and `Disabled`. `as_str()` returns `enabled` or `disabled`, and `from_stored(value)` reads those names back. A disabled provider keeps its links (doc comment).
  - `ClaimAttributes` is a `BTreeMap<String, String>` from a standard claim's name to the attribute that gives it, such as `given_name` to `givenName` or `address.locality` to `l`. The names are those of `hodor_identity::api::ClaimField`: the seventeen text claims, with the parts of the address as `address.<part>`. `phone_number_verified` and `address` as a whole are not among them.
  - `claims_from(attributes, read) -> StandardClaims` reads each named claim from the attribute's value through `read`, as given, and leaves out a claim `read` gives nothing for. It ignores the map entirely when one of its names is not a claim. A telephone number from it is never verified.
  - `LONGEST_CLAIM_VALUE` = 1024: the longest value, in characters, kept of a claim a provider gives. Past it no rule of a claim could hold.
  - `DirectorySettings` has the public fields `base`, `filter`, `subject_attribute`, `email_attribute`, `name_attribute` and `claim_attributes`. `new(base, filter)` uses the default attribute names `entryUUID`, `mail` and `cn`, and no claim attributes.
  - `SamlSettings` has the public fields `single_sign_on_address`, `certificate`, `email_attribute`, `name_attribute` and `claim_attributes`. `new(single_sign_on_address, certificate)` uses the default attribute names `email` and `name`, and no claim attributes. `key()` turns the certificate into a `hodor_saml::IdentityProviderKey`. If the certificate cannot be used, it returns `federation.saml_invalid` with the certificate error's reason as the error detail.
  - `ProviderSettings` has the public fields `display_name`, `issuer`, `client_id`, `scopes`, `creates_users`, `trusts_email`, `automatic_linking_domains: Vec<String>` (at most `MAX_AUTOMATIC_LINKING_DOMAINS` = 20 domain names, written as `RoutedDomain` writes them, each once, refused for a Microsoft provider that lets in any organization, `federation.automatic_linking_invalid`, and for a Facebook or a LinkedIn provider, `federation.facebook_invalid` and `federation.linkedin_invalid`; `links_automatically_for(domain)`), `directory: Option<DirectorySettings>` and `saml: Option<SamlSettings>`. Its methods are:
    - `default_scopes()` and `default_scopes_for(kind)`: `openid email profile` for OpenID Connect, `read:user user:email` for GitHub, and none for LDAP or SAML.
    - `default_issuer_for(kind)`: `https://github.com` for GitHub, and `None` for every other kind.
    - `checked()` and `checked_allowing(development_hosts)`, which both check the settings as OpenID Connect.
    - `checked_for(kind, development_hosts)`, which checks every rule for the given kind.
  - `ProviderSnapshot` holds all of a provider's stored state: `id`, `alias`, `kind`, `settings`, `client_secret: SealedSecret`, `status`, `created_at`, `updated_at` and `version: u32`.
  - `IdentityProvider` is the aggregate. Its functions are:
    - `create(alias, kind, settings, client_secret, development_hosts, now)` checks the settings and makes a new provider that is enabled, at version 0, with a newly generated id.
    - `from_snapshot(state)`, `snapshot()`, `id()`, `alias()` and `is_enabled()` rebuild or read it.
    - `change(settings, development_hosts, now) -> Result<bool, _>` checks and replaces the settings. It returns `false` and changes nothing when the checked settings equal the current ones.
    - `change_secret(sealed, now)` replaces the sealed client secret.
    - `set_status(status, now) -> bool` returns `false` when the status is already the one asked for.
  - `directory_host(address) -> Option<String>` returns the lowercased `host:port` of an `ldap://` or `ldaps://` address. The default ports are 389 and 636.
  - Crate-private: `MAX_PROVIDERS` = 20, `IDENTIFIER_PLACE` = `{identifier}` and `is_development_address(address, development_hosts)`.
- `lists.rs`
  - `PROVIDERS`, the shape of the list of providers the administration interface reads: filters `kind` and `status`, orders `alias`, `display_name`, `created_at` and `updated_at`, a search of the alias or the display name; the words of `PROVIDER_KINDS` and `PROVIDER_STATUSES`; `provider_value`, `provider_matches` and `provider_named` for a store in memory.
- `link.rs`
  - `Subject` is a provider's identifier for a person. `parse(value)` checks it and `expose()` returns it. Its `Debug` output is `Subject([REDACTED])`.
  - `LinkId` is the identifier of a link, declared with `hodor_kernel::define_id!`. The account pages name a link by it, so the subject never leaves the server.
  - `LinkingSession` is the identifier of the session a link is begun and finished in, the session's own identifier, declared with `hodor_kernel::define_id!` so that the context does not depend on the session context.
  - `ExternalIdentity` has the public fields `id: LinkId`, `provider_id`, `subject`, `user_id`, `linked_at` and `last_used_at`. The `id` is given when the link is made.
- `pending_authorization.rs`
  - `PendingAuthorization` has the public fields `transaction_id`, `link_user_id: Option<UserId>`, `provider_id`, `state_hash: [u8; 32]`, `nonce`, `code_verifier: SealedSecret`, `redirect_uri`, `expires_at`, `saml_answer: Option<SamlAnswer>` and `saml_receipt_hash: Option<[u8; 32]>`.
  - `SamlAnswer` is what a SAML response said once it was checked on arrival: `Verified { subject, email, name, claims }`, where `claims` is a `BTreeMap<String, String>` of the standard claims the provider's claim attributes gave, by the claim's name, as given; or `Refused { reason }`. `refusal_named(name)` reads a stored reason back as its fixed name.
- `pending_link.rs`
  - `PendingLink` has the public fields `transaction_id`, `provider_id`, `subject`, `user_id` and `expires_at`: the identity that waits, at one sign-in, for the person to prove the account whose address the provider vouched for. `PENDING_LINK_LIFETIME` is ten minutes.
  - `proof_of_account(methods) -> Option<&'static str>`: how the methods a sign-in satisfied prove the account, `password`, `passkey` or `another_provider` (for `external`); `None` for a code or a link by email alone.
- `routing.rs`
  - `RoutingRuleId`, declared with `hodor_kernel::define_id!`.
  - Limits: `MOST_ROUTING_RULES` = 50 a tenant, `MOST_RULE_DOMAINS` = 20, `MOST_RULE_NETWORKS` = 20, `MOST_RULE_PROVIDERS` = 10, `LONGEST_RULE_NAME` = 64, `PRIORITIES` = 1 to 1000, `DEFAULT_PRIORITY` = 100.
  - `RoutedDomain`: a domain written as a verified domain is (`parse` lowercases, removes a final dot and checks the rule of names of the tenant context, replicated here; `from_stored` reads only what `parse` wrote). `domain_of_address(typed)` is the domain after the last `@`, or `None`; `domain_given(given)` reads a domain alone.
  - `NetworkRange`: a CIDR range, an address alone being a range of one, with the bits after the prefix zero; `contains(address)` reads an IPv4 address mapped into IPv6 as IPv4.
  - `RoutingRuleInput` (what an interface gives, providers by alias), `check() -> CheckedRuleInput`, and `RoutingRuleParts::of(checked, provider_ids)`.
  - `RoutingRule`, the aggregate: `create(parts, now) -> (rule, event)`, `replace(parts, now) -> event`, `removed() -> event`, `from_snapshot`, `snapshot`, `id`, `parts`, `names_domain`, `matches(&SignInFacts, domain_held)` and `listing_order`. `RoutingRuleSnapshot` holds `id`, `parts`, `created_at`, `updated_at` and `version`.
  - `SignInFacts` has `application`, `domain` and `client`. `tried_for`, `deciding_rule`, `domain_is_named` and `routes_by_address` order and match the rules.
  - Errors: `routing_rule_invalid(detail)`, `unknown_provider(alias)`, `routing_rule_not_found()`, `too_many_routing_rules()`, `routing_rule_modified_concurrently()`.
- `event.rs`
  - `FederationEvent` is serialized untagged and implements `hodor_kernel::DomainEvent`. Each variant has its own event type:

| Variant | Fields | `event_type()` |
| --- | --- | --- |
| `ProviderCreated` | `provider_id`, `alias`, `kind` | `federation.provider_created` |
| `ProviderChanged` | `provider_id`, `alias`, `settings: Vec<&'static str>` (the names of the settings that changed, in `SETTING_NAMES` order) | `federation.provider_changed` |
| `ProviderSecretChanged` | `provider_id`, `alias` | `federation.provider_secret_changed` |
| `ProviderDisabled` | `provider_id`, `alias`, `policy: &'static str` (`keep`, `end_sessions` or `unlink`) | `federation.provider_disabled` |
| `ProviderPolicyApplied` | `provider_id`, `alias`, `policy`, `people: u32`, `complete: bool` (`false` when enabling stopped the run) | `federation.provider_policy_applied` |
| `ProfileSynchronized` | `provider_id`, `user_id`, `changed: u32`, `left_out: u32` | `federation.profile_synchronized` |
| `GroupsSynchronized` | `provider_id`, `user_id`, `added: Vec<GroupId>`, `removed: Vec<GroupId>`, `unknown_claims: u32`, `through: &'static str` (`sign_in`, `unlink` or `mapping_changed`) | `federation.groups_synchronized` |
| `ProviderEnabled` | `provider_id`, `alias` | `federation.provider_enabled` |
| `IdentityLinked` | `provider_id`, `user_id`, `through: &'static str` (`sign_in` or `account_page`), `proof: &'static str` (`new_person`, `password`, `passkey`, `another_provider`, `trusted_domain` or `recent_sign_in`) | `federation.identity_linked` |
| `IdentityUnlinked` | `provider_id`, `user_id`, `through: &'static str` (`account_page` or `provider_disabled`), `proof: &'static str` (`recent_sign_in` or `administrator`) | `federation.identity_unlinked` |
| `LinkRefused` | `provider_id: Option<ProviderId>`, `user_id`, `reason: &'static str`, `detail: Option<String>` (skipped when `None`) | `federation.link_refused` |
| `SignInRefused` | `provider_id: Option<ProviderId>`, `reason: &'static str`, `detail: Option<String>` (skipped when `None`) | `federation.sign_in_refused` |
| `RoutingRuleCreated` | `rule_id`, `name` | `federation.routing_rule_created` |
| `RoutingRuleChanged` | `rule_id`, `name` | `federation.routing_rule_changed` |
| `RoutingRuleRemoved` | `rule_id`, `name` | `federation.routing_rule_removed` |

## Invariants

- `lifecycle.rs` holds a provider's lifecycle: `DisablePolicy` (`keep` by default, `end_sessions`, `unlink`; another name is `federation.disable_policy_invalid`), `PolicyRun` (the policy, the last person done, the people reached, the start; `PEOPLE_PER_BATCH` = 100), `Precedence` (`provider`, `person`, `once`) with the fields each kind gives (at most `MAX_PRECEDENCE_FIELDS` = 64; none for Apple; a broken one is `federation.precedence_invalid` naming the field), `GroupMapping` (claim, exact value, group; at most `MAX_GROUP_MAPPINGS` = 50, values of 1 to `LONGEST_MAPPED_VALUE` = 1024 characters, only for `openid_connect`, `microsoft` of listed organizations, `ldap` and `saml`; a broken one is `federation.group_mappings_invalid` naming its place from 1), `GroupClaim` (the values a claim carries, or unknown: named in `_claim_names`, more than `MOST_CLAIM_VALUES` = 1000 values, or neither a text nor a list), and the pure rules of a sign-in after the first: `synchronized_profile`, `mapped_groups` and `group_changes`, which takes away only what the provider gave and nothing a claim that could not be read decides.
- `IdentityProvider::disable(policy, now)` keeps a run of `end_sessions` or `unlink` on the snapshot (`policy_run`); disabling a disabled provider again starts a run only of another policy that runs. `enable` removes the run and answers it, `advance_run` and `finish_run` move it.

- No event carries a secret or a subject (`event.rs` module doc comment). None of the variant fields above is a secret or a `Subject`.
- A routing rule offers a provider or Hodor's own ways; each part keeps its limit, a provider is named once, and a refusal is `federation.routing_rule_invalid` whose detail starts with the part (`name:`, `priority:`, `domains:`, `networks:`, `providers:`). Its times are kept to the microsecond (`to_the_microsecond`).
- The rules of the sign-in's application are tried before the tenant's, each by priority, then oldest; the first that matches decides. A rule matches when each criterion it has holds: its application, a domain the tenant holds verified, a network the client is in. A rule with domains never matches without an address.
- `Alias::parse` accepts 2 to 32 bytes of lowercase letters, digits and hyphens, starting with a letter or digit. Anything else is `federation.alias_invalid`.
- `Subject::parse` accepts 1 to 255 characters with no control characters, and changes nothing: no trimming and no change of case. Anything else is `federation.subject_invalid`. A subject must not be logged (`Subject::expose` doc comment), and its `Debug` output is redacted.
- `ProviderSettings::checked_for` checks the settings as a whole, and it stops at the first broken rule with an `Invalid` error:
  - Display name: trimmed, then 1 to 64 characters with no control characters (`federation.display_name_invalid`).
  - Issuer, by kind (`federation.issuer_invalid`):
    - SAML: an absolute `http://` or `https://` address, or a `urn:` name, of at most 512 printable characters (`check_entity_id`).
    - LDAP: `ldaps://`, or plain `ldap://` only when its `host:port` is in `development_hosts`.
    - Every other kind: an `https://` address with a host, with no user information, query or fragment, and at most 512 characters. Plain `http://` is accepted only at a host listed in `development_hosts` (`check_issuer`, `check_address`, `is_development_address`).
  - Client identifier: empty for SAML. For every other kind, 1 to 255 characters with no control characters, and no whitespace except for LDAP, where the bind name may contain spaces (`federation.client_id_invalid`).
  - Scopes (`federation.scopes_invalid`): each scope uses only the characters RFC 6749 allows and is at most 128 bytes. Repeated scopes are dropped. There are at most `MAX_SCOPES` = 16. The list must be empty for LDAP and SAML, and non-empty for every other kind. OpenID Connect must include `openid`.
  - Directory settings must be present for `Ldap` and absent for every other kind (`federation.directory_invalid`). `DirectorySettings::checked` requires the following:
    - a base of 1 to 255 characters;
    - a filter of at most 512 characters, wrapped in parentheses, with `{identifier}` exactly once;
    - attribute names of 1 to 64 bytes, made of a letter followed by letters, digits and hyphens, the claim attributes' included;
    - claim attributes named only by a claim `ClaimField::parse` knows, so `shoe_size` or `address` alone is `federation.directory_invalid`.
  - SAML settings must be present for `Saml` and absent for every other kind (`federation.saml_invalid`). `SamlSettings::checked` requires the following:
    - a single sign-on address that passes `check_address`;
    - a certificate of at most 16 kibibytes that `key()` accepts;
    - attribute names of 1 to 255 characters with no whitespace, the claim attributes' included;
    - claim attributes named only by a claim `ClaimField::parse` knows, or `federation.saml_invalid`.
- Only a directory or a SAML identity provider has claim attributes, since they live in `DirectorySettings` and `SamlSettings`: an OpenID Connect provider gives the claims by their own names, and GitHub by its own members.
- `IdentityProvider::change` checks the new settings against the provider's stored kind. The kind and alias of a provider cannot be changed: no method sets them.
- `ProviderSnapshot::version` is incremented on every stored change, for optimistic locking (field doc comment). The store does the incrementing (`ProviderStore::update` in [application](../application/EGM.md)), not this module.
- `ProviderKind::from_stored` and `ProviderStatus::from_stored` return the internal error `federation.stored_data_invalid` for a name they do not know.
- `PendingAuthorization` belongs to one sign-in, or to one session for a link begun from the account page, and is used once (doc comment). For a link, `transaction_id` holds the session's identifier and `link_user_id` names the person it is for; a sign-in's has `None`. `saml_answer` is kept at most once, and only for SAML providers; the response itself is never kept (field doc comment). The claims of a verified answer are kept unchecked: they are checked, leniently, when the person is created.

## Side Effects

- None. The module does no input or output, and it never reads the clock: every time comes in as a `now: Timestamp` parameter. The only exceptions are `IdentityProvider::create` and `RoutingRule::create`, which generate a fresh identifier.

## Verification

- Run: `cargo test -p hodor-federation`
