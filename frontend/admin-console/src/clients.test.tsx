import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { en } from "./messages/en";
import { show, UNPROTECTED } from "./showing";
import {
  applicationBody,
  BILLING,
  claimMapperBody,
  clientBody,
  empty,
  EXPORT,
  FINANCE,
  json,
  MAPPER,
  meBody,
  problem,
  tagged,
  WEB,
} from "./testing";

afterEach(cleanup);

const CLIENT = `GET /console/api/clients/${WEB}`;
const MAPPERS = `GET /console/api/clients/${WEB}/claim-mappers`;
const NO_MAPPERS = () => json(200, { items: [] });

/** The section of the client's page of this title. */
async function section(title: string) {
  return screen.findByRole("region", { name: title });
}

/** Chooses an option of a selector of a dialog. */
async function choose(dialog: HTMLElement, user: ReturnType<typeof show>["user"], label: string, option: string) {
  await user.click(within(dialog).getByRole("combobox", { name: label }));
  await user.click(await screen.findByRole("option", { name: option }));
}

describe("the sections of a client", () => {
  it("shows each section, and backchannel authentication and token exchange only for a client of their grant", async () => {
    show(`/tenants/acme/console/clients/${WEB}`, {
      "GET /console/api/me": [json(200, meBody())],
      [CLIENT]: [json(200, clientBody())],
      [MAPPERS]: [NO_MAPPERS()],
    });
    for (const title of [
      en.generalTitle,
      en.signInTitle,
      en.signaturesTitle,
      en.backchannelLogoutTitle,
      en.tokenLifetimes,
      en.claimMappersTitle,
    ]) {
      expect(await screen.findByRole("heading", { name: title })).toBeTruthy();
    }
    expect(screen.queryByRole("heading", { name: en.backchannelAuthenticationTitle })).toBeNull();
    expect(screen.queryByRole("heading", { name: en.tokenExchangeTitle })).toBeNull();
    expect(screen.queryByRole("heading", { name: en.registrationTitle })).toBeNull();
    expect(await screen.findByText(en.noClaimMappers)).toBeTruthy();
  });

  it("shows what a client that registered itself named, and the sections of its grants", async () => {
    show(`/tenants/acme/console/clients/${WEB}`, {
      "GET /console/api/me": [json(200, meBody())],
      [CLIENT]: [
        json(
          200,
          clientBody({
            grant_types: ["authorization_code", "urn:openid:params:grant-type:ciba", "urn:ietf:params:oauth:grant-type:token-exchange"],
            registered: true,
            application_type: "web",
            client_uri: "https://shop.example.com",
            backchannel_token_delivery_mode: "ping",
            backchannel_client_notification_endpoint: "https://shop.example.com/notify",
            exchange_rules: [{ subject_audience: "https://api.example.com", audience: "https://ledger.example.com" }],
          }),
        ),
      ],
      [MAPPERS]: [NO_MAPPERS()],
    });
    const registration = await section(en.registrationTitle);
    expect(within(registration).getByText("https://shop.example.com")).toBeTruthy();
    expect(within(registration).queryByRole("button", { name: en.changeSection })).toBeNull();
    const backchannel = await section(en.backchannelAuthenticationTitle);
    expect(within(backchannel).getByText(en.deliveryModes["ping"] ?? "")).toBeTruthy();
    expect(within(backchannel).getByText("https://shop.example.com/notify")).toBeTruthy();
    const exchange = await section(en.tokenExchangeTitle);
    expect(within(exchange).getByText("https://api.example.com => https://ledger.example.com")).toBeTruthy();
  });

  it("changes the sign-in settings alone, with the tag of the client as read", async () => {
    const { sent, user } = show(`/tenants/acme/console/clients/${WEB}`, {
      "GET /console/api/me": [json(200, meBody())],
      [CLIENT]: [tagged(200, clientBody(), "read-1")],
      [MAPPERS]: [NO_MAPPERS()],
      [`PATCH /console/api/clients/${WEB}`]: [
        tagged(
          200,
          clientBody({
            response_types: ["code", "code token"],
            browser_access_tokens: { scopes: ["orders"], marked_by: { kind: "user", id: EXPORT }, marked_at: "2026-11-23T14:03:11Z" },
            subject_type: "pairwise",
            sector_identifier_uri: "https://billing.example.com/sector.json",
            default_max_age: 600,
          }),
          "after-1",
        ),
      ],
    });
    const signIn = await section(en.signInTitle);
    expect(within(signIn).getByText(en.browserAccessTokensNotMarked)).toBeTruthy();
    await user.click(within(signIn).getByRole("button", { name: en.changeSection }));
    const dialog = await screen.findByRole("dialog");
    // The types that return an access token are offered only with the mark.
    expect(within(dialog).queryByRole("checkbox", { name: "code token" })).toBeNull();
    await user.click(within(dialog).getByRole("switch", { name: en.browserAccessTokensLabel }));
    await user.type(within(dialog).getByLabelText(en.browserAccessTokensScopesLabel), "orders");
    await user.click(within(dialog).getByRole("checkbox", { name: "code token" }));
    await user.click(within(dialog).getByRole("radio", { name: en.subjectTypes["pairwise"] ?? "" }));
    await user.click(within(dialog).getByLabelText(en.sectorIdentifierUriLabel));
    await user.paste("https://billing.example.com/sector.json");
    const maxAge = within(dialog).getByLabelText(en.defaultMaxAgeLabel);
    await user.type(maxAge, "ten");
    const save = within(dialog).getByRole("button", { name: en.saveSignIn });
    // Not a whole number: nothing is sent.
    expect(save.getAttribute("aria-disabled")).toBe("true");
    await user.clear(maxAge);
    await user.type(maxAge, "600");
    await user.click(within(dialog).getByLabelText(en.defaultAcrValuesLabel));
    await user.paste("urn:acr:silver urn:acr:gold");
    await user.click(save);
    expect(await within(signIn).findByText(en.browserAccessTokensMarked("orders"))).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    const change = sent.at(-1);
    expect(change?.ifMatch).toBe('"read-1"');
    expect(change?.body).toEqual({
      response_types: ["code", "code token"],
      browser_access_tokens: { scopes: ["orders"] },
      require_pkce: true,
      subject_type: "pairwise",
      sector_identifier_uri: "https://billing.example.com/sector.json",
      default_max_age: 600,
      default_acr_values: ["urn:acr:silver", "urn:acr:gold"],
      require_auth_time: false,
    });
  });

  it("refuses a change someone else made first, changes nothing, and shows the latest", async () => {
    const { sent, user } = show(`/tenants/acme/console/clients/${WEB}`, {
      "GET /console/api/me": [json(200, meBody())],
      [CLIENT]: [
        tagged(200, clientBody(), "read-1"),
        tagged(
          200,
          clientBody({
            token_policy: {
              access_token_seconds: 900,
              id_token_seconds: 300,
              refresh_token_seconds: 2592000,
              refresh_idle_seconds: 604800,
              consent_seconds: 86400,
            },
          }),
          "read-2",
        ),
      ],
      [MAPPERS]: [NO_MAPPERS()],
      [`PATCH /console/api/clients/${WEB}`]: [problem(412, "request.precondition_failed")],
    });
    const lifetimes = await section(en.tokenLifetimes);
    await user.click(within(lifetimes).getByRole("button", { name: en.changeSection }));
    const dialog = await screen.findByRole("dialog");
    const access = within(dialog).getByLabelText(en.accessTokenSecondsLabel);
    await user.clear(access);
    await user.type(access, "600");
    await user.click(within(dialog).getByRole("button", { name: en.saveTokenLifetimes }));
    expect(await within(dialog).findByText(en.changedSinceOpened)).toBeTruthy();
    expect(sent.at(-1)?.body).toEqual({
      token_policy: {
        access_token_seconds: 600,
        id_token_seconds: 300,
        refresh_token_seconds: 2592000,
        refresh_idle_seconds: 604800,
        consent_seconds: 0,
      },
    });
    await user.click(within(dialog).getByRole("button", { name: en.showLatest }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(await within(lifetimes).findByText(en.minutes(15))).toBeTruthy();
    expect(within(lifetimes).getByText(en.days(1))).toBeTruthy();
    expect(sent.filter((request) => request.method === "PATCH")).toHaveLength(1);
  });

  it("changes the algorithms, the request object addresses and the key set address", async () => {
    const { sent, user } = show(`/tenants/acme/console/clients/${WEB}`, {
      "GET /console/api/me": [json(200, meBody())],
      [CLIENT]: [json(200, clientBody({ authentication_method: "private_key_jwt", secrets: [] }))],
      [MAPPERS]: [NO_MAPPERS()],
      [`PATCH /console/api/clients/${WEB}`]: [
        json(
          200,
          clientBody({
            authentication_method: "private_key_jwt",
            secrets: [],
            id_token_signed_response_alg: "PS256",
            request_object_signing_alg: "none",
          }),
        ),
      ],
    });
    const signatures = await section(en.signaturesTitle);
    expect(within(signatures).getByText(en.plainJson)).toBeTruthy();
    expect(within(signatures).getByText(en.anyOfItsKeys)).toBeTruthy();
    await user.click(within(signatures).getByRole("button", { name: en.changeSection }));
    const dialog = await screen.findByRole("dialog");
    await choose(dialog, user, en.idTokenAlgorithmLabel, "PS256");
    await choose(dialog, user, en.userinfoAlgorithmLabel, "ES256");
    await choose(dialog, user, en.requestObjectAlgorithmLabel, en.unsignedOnly);
    await user.click(within(dialog).getByLabelText(en.requestUrisLabel));
    await user.paste("https://billing.example.com/requests/");
    await user.click(within(dialog).getByLabelText(en.jwksUriLabel));
    await user.paste("https://billing.example.com/jwks.json");
    await user.click(within(dialog).getByRole("button", { name: en.saveSignatures }));
    expect(await within(signatures).findByText(en.unsignedOnly)).toBeTruthy();
    expect(sent.at(-1)?.body).toEqual({
      id_token_signed_response_alg: "PS256",
      userinfo_signed_response_alg: "ES256",
      authorization_signed_response_alg: "ES256",
      request_object_signing_alg: "none",
      request_uris: ["https://billing.example.com/requests/"],
      jwks_uri: "https://billing.example.com/jwks.json",
    });
  });

  it("changes the back-channel logout, the backchannel authentication and the exchange rules", async () => {
    const grants = ["client_credentials", "urn:openid:params:grant-type:ciba", "urn:ietf:params:oauth:grant-type:token-exchange"];
    const { sent, user } = show(`/tenants/acme/console/clients/${WEB}`, {
      "GET /console/api/me": [json(200, meBody())],
      [CLIENT]: [json(200, clientBody({ grant_types: grants }))],
      [MAPPERS]: [NO_MAPPERS()],
      [`PATCH /console/api/clients/${WEB}`]: [
        json(200, clientBody({ grant_types: grants, backchannel_logout_uri: "https://billing.example.com/logout" })),
        json(200, clientBody({ grant_types: grants, backchannel_token_delivery_mode: "push" })),
        json(200, clientBody({ grant_types: grants })),
      ],
    });
    const logout = await section(en.backchannelLogoutTitle);
    await user.click(within(logout).getByRole("button", { name: en.changeSection }));
    let dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByLabelText(en.backchannelLogoutUriLabel));
    await user.paste("https://billing.example.com/logout");
    await user.click(within(dialog).getByRole("switch", { name: en.backchannelLogoutSessionRequiredLabel }));
    await user.click(within(dialog).getByRole("button", { name: en.saveBackchannelLogout }));
    expect(await within(logout).findByText("https://billing.example.com/logout")).toBeTruthy();
    expect(sent.at(-1)?.body).toEqual({
      backchannel_logout_uri: "https://billing.example.com/logout",
      backchannel_logout_session_required: true,
    });

    const backchannel = await section(en.backchannelAuthenticationTitle);
    await user.click(within(backchannel).getByRole("button", { name: en.changeSection }));
    dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("radio", { name: en.deliveryModes["push"] ?? "" }));
    const save = within(dialog).getByRole("button", { name: en.saveBackchannelAuthentication });
    // Push needs where to send the tokens.
    expect(save.getAttribute("aria-disabled")).toBe("true");
    await user.click(within(dialog).getByLabelText(en.notificationEndpointLabel));
    await user.paste("https://billing.example.com/tokens");
    await choose(dialog, user, en.backchannelSigningLabel, "PS256");
    await user.click(save);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.at(-1)?.body).toEqual({
      backchannel_token_delivery_mode: "push",
      backchannel_client_notification_endpoint: "https://billing.example.com/tokens",
      backchannel_authentication_request_signing_alg: "PS256",
    });

    const exchange = await section(en.tokenExchangeTitle);
    await user.click(within(exchange).getByRole("button", { name: en.changeSection }));
    dialog = await screen.findByRole("dialog");
    const rules = within(dialog).getByLabelText(en.exchangeRulesLabel);
    await user.type(rules, "https://api.example.com");
    expect(await within(dialog).findByText(en.exchangeRulesInvalid)).toBeTruthy();
    await user.type(rules, " => https://ledger.example.com");
    await user.click(within(dialog).getByRole("button", { name: en.saveExchangeRules }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.at(-1)?.body).toEqual({
      exchange_rules: [{ subject_audience: "https://api.example.com", audience: "https://ledger.example.com" }],
    });
  });

  it("offers no change to a person who may only read clients", async () => {
    show(`/tenants/acme/console/clients/${WEB}`, {
      "GET /console/api/me": [json(200, meBody(["applications:read"]))],
      [CLIENT]: [json(200, clientBody())],
      [MAPPERS]: [json(200, { items: [claimMapperBody()] })],
    });
    const signIn = await section(en.signInTitle);
    expect(within(signIn).queryByRole("button", { name: en.changeSection })).toBeNull();
    const mappers = await section(en.claimMappersTitle);
    expect(await within(mappers).findByText("tier")).toBeTruthy();
    expect(within(mappers).queryByRole("button", { name: en.addClaimMapper })).toBeNull();
    expect(within(mappers).queryByRole("button", { name: en.remove })).toBeNull();
  });
});

describe("the claim mappers of a client", () => {
  const PATH = `/console/api/clients/${WEB}/claim-mappers/${MAPPER}`;

  it("adds a claim from an attribute of the person, in the tokens chosen", async () => {
    const { sent, user } = show(`/tenants/acme/console/clients/${WEB}`, {
      "GET /console/api/me": [json(200, meBody())],
      [CLIENT]: [json(200, clientBody({ allowed_scopes: ["openid", "profile"] }))],
      [MAPPERS]: [NO_MAPPERS(), json(200, { items: [claimMapperBody({ claim: "first_name" })] })],
      [`POST /console/api/clients/${WEB}/claim-mappers`]: [
        problem(409, "oauth.claim_mapper_name_taken"),
        json(201, claimMapperBody({ claim: "first_name" })),
      ],
    });
    const mappers = await section(en.claimMappersTitle);
    await user.click(within(mappers).getByRole("button", { name: en.addClaimMapper }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.claimNameLabel), "first_name");
    await user.click(within(dialog).getByRole("checkbox", { name: en.claimTargets["access_token"] ?? "" }));
    await choose(dialog, user, en.claimScopeLabel, "profile");
    await choose(dialog, user, en.claimAttributeLabel, "given_name");
    const save = within(dialog).getByRole("button", { name: en.saveClaimMapper });
    await user.click(save);
    expect(await within(dialog).findByText(en.valueInvalid["oauth.claim_mapper_name_taken"] ?? "")).toBeTruthy();
    await user.click(save);
    expect(await within(mappers).findByText("first_name")).toBeTruthy();
    const posts = sent.filter((request) => request.method === "POST");
    expect(posts.at(-1)?.body).toEqual({
      claim: "first_name",
      targets: ["id_token", "access_token"],
      scope: "profile",
      source: { kind: "attribute", attribute: "given_name" },
    });
    // The same action sent again keeps its key; a new action has its own.
    expect(posts[0]?.idempotencyKey).toMatch(/^[0-9a-f-]{36}$/);
  });

  it("refuses a constant that is not JSON before asking the server", async () => {
    const { sent, user } = show(`/tenants/acme/console/clients/${WEB}`, {
      "GET /console/api/me": [json(200, meBody())],
      [CLIENT]: [json(200, clientBody())],
      [MAPPERS]: [NO_MAPPERS(), json(200, { items: [] })],
      [`POST /console/api/clients/${WEB}/claim-mappers`]: [json(201, claimMapperBody())],
    });
    const mappers = await section(en.claimMappersTitle);
    await user.click(within(mappers).getByRole("button", { name: en.addClaimMapper }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.claimNameLabel), "tier");
    await user.click(within(dialog).getByRole("radio", { name: en.claimSources["constant"] ?? "" }));
    const value = within(dialog).getByLabelText(en.constantLabel);
    await user.type(value, "gold");
    expect(await within(dialog).findByText(en.constantNotJson)).toBeTruthy();
    const save = within(dialog).getByRole("button", { name: en.saveClaimMapper });
    expect(save.getAttribute("aria-disabled")).toBe("true");
    await user.clear(value);
    // A brace is typed doubled to user-event.
    await user.type(value, '"gold"');
    await user.click(save);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.at(-2)?.body).toEqual({
      claim: "tier",
      targets: ["id_token"],
      scope: null,
      source: { kind: "constant", value: "gold" },
    });
  });

  it("reads a mapper before changing or removing it, and sends the tag of that read", async () => {
    const { sent, user } = show(`/tenants/acme/console/clients/${WEB}`, {
      "GET /console/api/me": [json(200, meBody())],
      [CLIENT]: [json(200, clientBody())],
      [MAPPERS]: [
        json(200, { items: [claimMapperBody()] }),
        json(200, { items: [claimMapperBody({ source: { kind: "group_member", group_id: FINANCE } })] }),
        json(200, { items: [] }),
      ],
      [`GET ${PATH}`]: [tagged(200, claimMapperBody(), "mapper-1"), tagged(200, claimMapperBody(), "mapper-2")],
      [`PUT ${PATH}`]: [json(200, claimMapperBody({ source: { kind: "group_member", group_id: FINANCE } }))],
      [`DELETE ${PATH}`]: [empty(204)],
    });
    const mappers = await section(en.claimMappersTitle);
    expect(await within(mappers).findByText("tier")).toBeTruthy();
    await user.click(within(mappers).getByRole("button", { name: en.changeSection }));
    const dialog = await screen.findByRole("dialog");
    // Filled from the read: the constant it had.
    expect((within(dialog).getByLabelText(en.constantLabel) as HTMLTextAreaElement).value).toBe('"gold"');
    await user.click(within(dialog).getByRole("radio", { name: en.claimSources["group_member"] ?? "" }));
    await user.type(within(dialog).getByLabelText(en.groupIdentifierLabel), FINANCE);
    await user.click(within(dialog).getByRole("button", { name: en.saveClaimMapper }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.ifMatch).toBe('"mapper-1"');
    expect(put?.body).toEqual({
      claim: "tier",
      targets: ["id_token"],
      scope: null,
      source: { kind: "group_member", group_id: FINANCE },
    });

    await user.click(await within(mappers).findByRole("button", { name: en.remove }));
    const removing = await screen.findByRole("dialog");
    await user.click(within(removing).getByRole("button", { name: en.removeClaimMapper }));
    expect(await within(mappers).findByText(en.noClaimMappers)).toBeTruthy();
    expect(sent.find((request) => request.method === "DELETE")?.ifMatch).toBe('"mapper-2"');
  });
});

describe("a new secret", () => {
  it("is given with its lifetime and how long the previous one keeps working", async () => {
    const { sent, user } = show(`/tenants/acme/console/clients/${WEB}`, {
      "GET /console/api/me": [json(200, meBody())],
      [CLIENT]: [tagged(200, clientBody(), "read-1"), json(200, clientBody())],
      [MAPPERS]: [NO_MAPPERS()],
      [`POST /console/api/clients/${WEB}/secrets`]: [
        json(201, {
          id: "0193f1c2-0000-7000-8000-0000000000d2",
          client_secret: "hodor_cs_new",
          created_at: "2026-11-22T15:03:11Z",
          expires_at: "2027-02-20T15:03:11Z",
        }),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.rotateSecret }));
    const dialog = await screen.findByRole("dialog");
    // A dialog that asks for the name says so under its title.
    expect(within(dialog).getByText(`${en.level(2)} · ${en.levelFriction[2]}`, { exact: false })).toBeTruthy();
    const lifetime = within(dialog).getByLabelText(en.newSecretLifetimeLabel);
    expect((lifetime as HTMLInputElement).value).toBe("365");
    await user.clear(lifetime);
    await user.type(lifetime, "731");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("Billing web site")), "Billing web site");
    const confirm = within(dialog).getByRole("button", { name: en.rotateSecret });
    // More than 730 days is not offered.
    expect(confirm.getAttribute("aria-disabled")).toBe("true");
    await user.clear(lifetime);
    await user.type(lifetime, "90");
    const keep = within(dialog).getByLabelText(en.keepPreviousLabel);
    await user.clear(keep);
    await user.type(keep, "0");
    await user.click(confirm);
    expect((await screen.findByTestId("shown-once")).textContent).toBe("hodor_cs_new");
    const post = sent.find((request) => request.method === "POST");
    expect(post?.body).toEqual({ lifetime_days: 90, keep_previous_days: 0 });
    expect(post?.ifMatch).toBe('"read-1"');
  });
});

describe("the general form of a client", () => {
  const APPLICATION = `/tenants/acme/console/applications/${BILLING}`;
  // Answers are used up as they are given: each test has its own.
  const opened = () => ({
    "GET /console/api/me": [json(200, meBody())],
    [`GET /console/api/applications/${BILLING}`]: [json(200, applicationBody())],
    [`GET /console/api/applications/${BILLING}/clients`]: [json(200, { items: [] })],
    // The page's list, then the form's, which gathers the tenant's types of authorization details.
    "GET /console/api/resource-servers": [json(200, { items: [] }), json(200, { items: [] })],
  });

  it("creates a client of a secret with its first secret's lifetime, acting as a service account", async () => {
    const { sent, user } = show(APPLICATION, {
      ...opened(),
      [`POST /console/api/applications/${BILLING}/clients`]: [
        json(201, { ...clientBody({ principal: EXPORT }), client_secret: "hodor_cs_first" }),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.addClient }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByLabelText(en.clientNameLabel));
    await user.paste("Billing web site");
    await user.click(within(dialog).getByLabelText(en.redirectUrisLabel));
    await user.paste("https://billing.example.com/callback");
    await user.click(within(dialog).getByRole("checkbox", { name: en.grants["client_credentials"] ?? "" }));
    // Any confidential client may act as a service account or an agent.
    const principal = within(dialog).getByLabelText(en.principalServiceAccountLabel);
    await user.type(principal, "not an identifier");
    const lifetime = within(dialog).getByLabelText(en.firstSecretLifetimeLabel);
    await user.clear(lifetime);
    await user.type(lifetime, "90");
    const create = within(dialog).getByRole("button", { name: en.addClient });
    await user.click(create);
    expect(await within(dialog).findByText(en.principalNotAnIdentifier)).toBeTruthy();
    await user.clear(principal);
    await user.click(principal);
    await user.paste(EXPORT);
    await user.click(create);
    expect((await screen.findByTestId("shown-once")).textContent).toBe("hodor_cs_first");
    expect(sent.at(-1)?.body).toEqual({
      name: "Billing web site",
      type: "confidential",
      authentication_method: "client_secret_basic",
      grant_types: ["authorization_code", "client_credentials"],
      redirect_uris: ["https://billing.example.com/callback"],
      post_logout_redirect_uris: [],
      frontchannel_logout_uri: null,
      frontchannel_logout_session_required: false,
      allowed_origins: [],
      allowed_scopes: ["openid"],
      principal: EXPORT,
      tls_client_certificate_bound_access_tokens: false,
      introspection_signed_response_alg: "ES256",
      ...UNPROTECTED,
      secret_lifetime_days: 90,
    });
  });

  it("creates a client of a forwarded certificate naming a subject value, which is no workload", async () => {
    const { sent, user } = show(APPLICATION, {
      ...opened(),
      [`POST /console/api/applications/${BILLING}/clients`]: [
        json(201, clientBody({ authentication_method: "tls_client_auth", secrets: [], tls_client_auth_san_dns: "billing.example.com" })),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.addClient }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByLabelText(en.clientNameLabel));
    await user.paste("Billing web site");
    // A client of its own key in a certificate is offered.
    expect(within(dialog).getByRole("radio", { name: en.methods["self_signed_tls_client_auth"] ?? "" })).toBeTruthy();
    await user.click(within(dialog).getByRole("radio", { name: en.methods["tls_client_auth"] ?? "" }));
    expect(within(dialog).getByText(en.workloadMethodLead)).toBeTruthy();
    await user.click(within(dialog).getByRole("radio", { name: en.subjectValueChoice }));
    expect(within(dialog).queryByText(en.workloadMethodLead)).toBeNull();
    expect(within(dialog).queryByLabelText(en.spiffeIdLabel)).toBeNull();
    // No secret: no lifetime of one.
    expect(within(dialog).queryByLabelText(en.firstSecretLifetimeLabel)).toBeNull();
    await choose(dialog, user, en.subjectMemberLabel, en.subjectMembers["san_dns"] ?? "");
    await user.click(within(dialog).getByLabelText(en.subjectValueLabel));
    await user.paste("billing.example.com");
    await user.click(within(dialog).getByRole("checkbox", { name: en.grants["authorization_code"] ?? "" }));
    await user.click(within(dialog).getByRole("checkbox", { name: en.grants["urn:ietf:params:oauth:grant-type:token-exchange"] ?? "" }));
    await user.click(within(dialog).getByRole("button", { name: en.addClient }));
    await waitFor(() => expect(sent.some((request) => request.method === "POST")).toBe(true));
    expect(sent.at(-1)?.body).toMatchObject({
      authentication_method: "tls_client_auth",
      // No workload: it may sign people in, too.
      grant_types: ["authorization_code", "client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"],
      tls_client_auth_subject_dn: null,
      tls_client_auth_san_dns: "billing.example.com",
      tls_client_auth_san_uri: null,
      tls_client_auth_san_ip: null,
      tls_client_auth_san_email: null,
    });
    expect(sent.at(-1)?.body).not.toHaveProperty("principal");
    expect(sent.at(-1)?.body).not.toHaveProperty("secret_lifetime_days");
  });

  it("offers the JWT bearer grant only to a confidential client without a principal or a security profile", async () => {
    const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    const { sent, user } = show(APPLICATION, {
      ...opened(),
      [`POST /console/api/applications/${BILLING}/clients`]: [
        json(201, { ...clientBody({ grant_types: [JWT_BEARER] }), client_secret: "hodor_cs_first" }),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.addClient }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.clientNameLabel), "Partner pipeline");
    const grant = () => within(dialog).queryByRole("checkbox", { name: en.grants[JWT_BEARER] ?? "" });
    await user.click(within(dialog).getByRole("checkbox", { name: en.grants["authorization_code"] ?? "" }));
    expect(within(dialog).queryByText(en.jwtBearerGrantHint)).toBeNull();
    await user.click(grant() as HTMLElement);
    // Beside it: the client presents only the assertions of the issuers that list it.
    expect(within(dialog).getByText(en.jwtBearerGrantHint)).toBeTruthy();

    // Not for a client acting as a service account or an agent.
    const principal = within(dialog).getByLabelText(en.principalServiceAccountLabel);
    await user.click(principal);
    await user.paste(EXPORT);
    expect(grant()).toBeNull();
    await user.clear(principal);
    expect(grant()).toBeTruthy();

    // Not under a security profile.
    await user.click(within(dialog).getByRole("radio", { name: en.securityProfiles["fapi2_security"] ?? "" }));
    expect(grant()).toBeNull();
    await user.click(within(dialog).getByRole("radio", { name: en.securityProfiles["none"] ?? "" }));
    expect(grant()).toBeTruthy();

    // Never for a public client.
    await user.click(within(dialog).getByRole("radio", { name: en.clientTypes["public"] ?? "" }));
    expect(grant()).toBeNull();
    await user.click(within(dialog).getByRole("radio", { name: en.clientTypes["confidential"] ?? "" }));
    expect((grant() as HTMLInputElement).checked).toBe(true);

    await user.click(within(dialog).getByRole("button", { name: en.addClient }));
    await waitFor(() => expect(sent.some((request) => request.method === "POST")).toBe(true));
    expect(sent.at(-1)?.body).toMatchObject({ type: "confidential", grant_types: [JWT_BEARER], security_profile: null });
    expect(sent.at(-1)?.body).not.toHaveProperty("principal");
  });
});
