# messages

## Overview

The copy of the administration console in every language it has, and the
helpers that turn values into text for a person: choosing a language,
describing a failure, formatting a time. Screens never hold literal text; they
read it from a `Messages` object.

## Interface

- `index.ts:LANGUAGES` - the languages the console has, in order: `[en, ptBR]`.
- `index.ts:chooseMessages(preferred)` - returns the `Messages` for the first
  preferred language tag the console has (`main.tsx` passes
  `navigator.languages`).
- `index.ts:describe(failure, text)` - the text to show for a `Failure` from
  `../client.ts`. For a refusal whose `detail` names the reason in what was
  sent (the codes of `NAMES_ITS_REASON`: a certificate authority's or an
  intermediate's request, a SAML certificate, a setting of the tenant, a
  claim, a custom attribute, or a brand, its theme or its logo, such as the
  pair of colors below level AA), `text.serverReason` follows what the console
  says of the code with the server's reason.
- `index.ts:moment(written, text)` - a time written by the server, formatted
  for the language of `text`.
- `index.ts:named(names, name)` - `names[name]`, or `name` itself when the key
  is missing.
- `index.ts:lifetime(seconds, text)` - a lifetime in the largest whole unit:
  `text.days` when it divides into days, then `text.hours`, else
  `text.minutes` rounded.
- `en.ts:en` - the English copy, `locale: "en"`; `en.ts:Messages` is
  `typeof en` and is re-exported by `index.ts`. It spreads the copy of each
  area of screens kept in a file of its own: `en-clients.ts:enClients` (the
  sections of a client, claim mappers, the new secret's lifetime),
  `en-oauth.ts:enOAuth` (the tenant's OAuth settings and client
  registration), `en-authorization.ts:enAuthorization` (roles and
  permissions, resource servers and their types of authorization details,
  bindings, access control lists, giving a role), `en-policies.ts:enPolicies` (policies, the record of decisions,
  the audit log's filters) and `en-posture.ts:enPosture` (the security
  posture, with its lookup tables `severities`, `postureChecks` and
  `postureFixes` by check, `postureObjects` by object type and
  `postureSignals` by signal, and `recordNotFound` of the audit record its
  changes open; its "Read again" is the policies' `readAgain`); and each
  file's refusals, `enClientsInvalid`, `enOAuthInvalid`,
  `enAuthorizationInvalid`, `enPoliciesInvalid`, `enPostureInvalid` and
  `enRoutingInvalid`, into `valueInvalid`. Issue-175 adds `en-directory.ts:enDirectory` (a person's
  page, the schema of custom attributes, break-glass accounts),
  `en-security.ts:enSecurity` (signing keys, the certificate authority and
  its intermediates, authorities for client certificates),
  `en-tenant.ts:enTenant` (the tenant's settings, support grants, the audit
  log's chain and export, and, with Issue-187, the brand and the logos of
  the tenant and its organizations) and `en-providers.ts:enProviders` (identity
  providers of every kind, with their automatic linking domains, precedence,
  group mappings, disable policy and policy run, choosing members, owners and principals by name,
  rotating API keys and an endpoint's secret) and `en-alerts.ts:enAlerts`
  (security alerts and audit streams), with their `…Invalid` tables. Issue-182
  adds `en-routing.ts:enRouting` (routing rules and domains, with
  `routingSends(parts)`, the sentence of whom a rule sends where from its
  `RoutingSentenceParts`, `routingOwnWaysOff` and `routingOwnWaysOn`, and
  the lookup tables `domainStatuses`, `checkOutcomes` and
  `domainStateLeads`). Issue-191 adds `en-flow.ts:enFlow` (the sign-in
  flow, its versions, the editor, the report, the simulation, publishing,
  rolling back and report-only, every key starting with `flow`; its lookup
  tables include `flowStates`, `flowSeverities`, `flowProblemCodes`,
  `flowAuthenticatorNames`, `flowRequirements`, `flowConditionKinds`,
  `flowFacts`, `flowMeans`, `flowComparisons`, `flowCannotCompleteBecause`
  and `flowPassedOverBecause`) with `enFlowInvalid`, the refusals of a
  document and of a publication; and in `en.ts` the hints of `ChooseByName` (`chooseUserHint`,
  `chooseGroupHint`, `chooseNothingFound`) and `serverReason`. Issue-190
  adds to `en-tenant.ts` the card of text messages (`textMessagesTitle`,
  `textMessagesLead`, the switches `phoneNumbersLabel`, `textSignInLabel`,
  `textSecondFactorLabel`, the countries `countriesLabel`, `noCountries`,
  `countryLabel`, `countryHint`, `addCountry`, `removeCountry`,
  `countriesRule`, `usesNeedPhoneNumbers`, `saveTextMessages`, and the
  warnings `textSignInOnWarning`, `textSecondFactorOffWarning`), the
  refusals `credential.hotp_not_found` and `identity.phone_number_not_found`
  to `enTenantInvalid`, and to `en.ts` a person's number and token
  (`phoneNumber`, `phoneOnlyThePerson`, `removePhoneNumber`,
  `phoneCountsAsSecondFactor`, `phoneSignsInOnly`, `hotpToken`,
  `noHotpOffered`, `removeHotp`, `removeConsequenceIdentifier`,
  `removeConsequenceAddsAgain`, `removeConsequenceAddsAgainValue`).
- `en.ts:en` groups - plain keys (`locale`, `product`, `console`, `loading`,
  `scope`, `navigation`, `tenant`), then comment-marked groups for who may be
  here, the frame, navigation, failures, users, one user, the ladder, audit,
  identity providers, applications, resource servers, clients, groups and
  organizations alike, groups, organizations, the page of a user, a secret
  shown once, service accounts and agents, API keys, webhooks and trust
  domains; lookup tables `roles`, `status`, `kinds`, `providerStatus`,
  `clientTypes`, `clientTypeHints`, `methods`,
  `methodHints`, `grants`, `memberKinds`, `unitKinds`, `messageLanguages`,
  `trustDomainSources`, `trustDomainSourceHints`, `bundleFailures`,
  `valueInvalid` and the list
  `levelFriction`; text-building functions such as `noAccess`, `sessionUntil`,
  `userCreated`, `typeToConfirm` and `requestIdentifier`. The page of a user has
  `standardClaims`, `noStandardClaims` and `claimLabel(claim)`, the label of
  a standard claim or of a part of the address (`address.locality` and the
  others), the claim's own name when unknown.
- `pt-BR.ts:ptBR` - the Brazilian Portuguese copy, `locale: "pt-BR"`, declared
  as `Messages`, spreading `pt-BR-clients.ts`, `pt-BR-oauth.ts`,
  `pt-BR-authorization.ts`, `pt-BR-policies.ts`, `pt-BR-posture.ts`,
  `pt-BR-directory.ts`, `pt-BR-security.ts`, `pt-BR-tenant.ts`,
  `pt-BR-providers.ts`, `pt-BR-alerts.ts`, `pt-BR-routing.ts` and
  `pt-BR-flow.ts` as `en.ts` spreads its
  area files; each is typed `typeof` its English one.
- A new area of screens adds `en-<area>.ts` and `pt-BR-<area>.ts` and spreads
  them in `en.ts` and `pt-BR.ts`, keeping its keys apart from those of other
  areas by their names (docs/architecture/admin-console.md, "How a screen is
  built").

## Invariants

- `pt-BR.ts:ptBR` is typed `Messages`, so it must have exactly the keys of
  `en`; a missing or extra key is a type error. The inner keys of the lookup
  tables (`roles`, `status`, `valueInvalid` and the rest) are typed
  `Record<string, string>` and are not checked by the type;
  `messages.test.ts` checks that every language has the same keys in each,
  and that every refusal of trust domains and of a client's workload
  identity is said in words in every language.
- `index.ts:chooseMessages` lowercases each preferred tag and tries, for that
  tag, an exact match on `locale` and then a match on the primary subtag (the
  part before the first `-`) before moving to the next tag; so `pt-PT` picks
  `ptBR`, and an earlier tag always wins over a later one. With no match it
  returns `en`.
- `index.ts:describe` returns `text.unreachable` whenever `failure.status` is
  `0`. Otherwise it maps known problem codes (for example
  `request.precondition_failed` to `changedSinceOpened`,
  `request.change_in_progress` to `changeInProgress`, `admin.forbidden`,
  `identity.identifier_taken`, `identity.email_invalid`,
  `identity.user_not_found`, `identity.invalid_transition`,
  `federation.provider_not_found`, `federation.alias_taken`,
  `federation.too_many_providers`, `federation.not_configured`,
  `federation.provider_modified_concurrently`, `identity.group_cycle`,
  `identity.group_nesting_too_deep`, `identity.unit_not_empty` and the other
  codes of groups and organizations, of workloads and webhooks, and
  `keys.trust_domain_not_found`, `keys.trust_domain_name_taken`,
  `keys.too_many_trust_domains`, `keys.trust_domain_changed`,
  `oauth.client_spiffe_id_taken`, `oauth.client_linkerd_identity_taken`,
  `tenant.posture_finding_not_found`, `tenant.posture_acceptance_not_found`
  and `tenant.posture_acceptances_too_many`) to their text, and
  `federation.routing_rule_invalid` with a `detail` to
  `routingRuleRefused(detail)`, `federation.precedence_invalid` with a
  `detail`, the field, to `precedenceRefused(detail)`, and
  `federation.group_mappings_invalid` with a `detail` in digits, the
  mapping's place from 1, to `groupMappingRefused(detail)`, then tries
  `text.valueInvalid[code]`, and falls back to `somethingWrong` followed by
  `requestIdentifier(requestId)` when the failure carries a request identifier.
  No HTTP status other than `0` is looked at.
- `index.ts:moment` returns the original string when it does not parse as a
  date, and otherwise formats with
  `Intl.DateTimeFormat(text.locale, { dateStyle: "medium", timeStyle: "short" })`.
- `en.ts:levelFriction` has entries for levels 0 to 2 only.

## Side Effects

- None. Every export is a constant or a pure function.

## Verification

- Run from `frontend/admin-console`: `npm test` (Vitest; `messages.test.ts`
  covers this directory).
