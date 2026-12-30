#!/usr/bin/env python3
"""The demonstration of Milestone 23: the consoles completed.

Runs against the development stack and does what an operator, an
administrator in the console and a person on their account pages would do.
From the console only, Ana makes clients of every kind with the settings the
interface has, gives a role, binds a resource server to Open Policy Agent,
drafts a policy version, checks, tests and simulates it; the operator
publishes it with `hodor-cli policy publish`, and the console sees it live
on every instance. Ana reads the record of decisions, rotates the signing
key, edits a person's standard claims and custom attributes, and chooses a
group's member by name. Bia, on her account pages, sees her two sessions
and the applications of each, signs one application out, ends the other
session, withdraws a consent, links her identity at the development provider
after proving both, and downloads her data. She asks for her account's
deletion, cancels it by signing in, asks again, and is erased after the
tenant's grace period. Every answer is checked; the first one that is not
what it should be stops the demonstration with a non-zero exit status.

    docker compose -f deploy/docker/compose.yaml up --build --wait
    python3 deploy/demo/the_consoles_completed.py

It needs Python 3 and Docker, and nothing outside the standard library. It
starts an Open Policy Agent instance of its own next to the stack, and
removes it at the end. A tenant's grace before a deletion is one day at the
least, but for none: the script moves the deletion date into the past in
the stack's database, standing in for the day. See
docs/operations/quick-start.md.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse

from administration_interface import bootstrap
from authorization import API, PolicyAgent, configuration, evaluate, stack_network, token_for
from demo import SERVER, Browser, Failed, check, cli, request, shown, step, until
from external_identities import completed, post_form, query_of, rejected, through_openid, who
from requests_and_claims import Key
from the_console_protects_itself import Console, in_tenant, sign_in_moved_back
from what_was_left_out import (
    PASSWORD, RECEIVER_INSIDE, SectorApplication, a_person, received, refused,
)

REPOSITORY = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# Names of fields that would hold a secret, in a page of the console or an export.
SECRET_NAMES = ("password", "client_secret", "secret_hash", "totp_secret", "public_key", "credential_id")


def signed_in(tenant, address):
    """A browser signed in with the password, holding its session's CSRF
    token, which the account pages' changes carry."""
    browser = Browser()
    check(completed(browser.sign_in(tenant, address, PASSWORD)), f"{address} signed in with the password")
    browser.call("GET", f"/tenants/{tenant}/interaction/session")
    return browser


class TaggedConsole(Console):
    """Ana's console, sending each change with the tag of the read the
    screen showed, as the admin console does (Decision 0118)."""

    def read(self, path):
        """A read, and the `ETag` it answered."""
        answer = self.raw("GET", path)
        if answer.code in ("console.step_up_required", "console.reauthentication_required"):
            self.step_up()
            answer = self.raw("GET", path)
        if answer.status != 200:
            raise Failed(f"GET {path} answered {answer.status} in the console: {answer.text}")
        return answer.json(), answer.headers.get("ETag", "")

    def tagged(self, method, path, body, tag):
        """A change with `If-Match`, raw: what the console interface answered."""
        def send():
            return self.browser.call(method, f"/tenants/{self.tenant}/console/api{path}", body, {"If-Match": tag})
        answer = send()
        if answer.code in ("console.step_up_required", "console.reauthentication_required"):
            self.step_up()
            answer = send()
        return answer

    def change(self, method, path, body, tag):
        answer = self.tagged(method, path, body, tag)
        if answer.status not in (200, 201, 204):
            raise Failed(f"{method} {path} answered {answer.status} in the console: {answer.text}")
        return answer.json() if answer.text else {}


class ThirdPartyApplication(SectorApplication):
    """An application that is not the tenant's own: the person is asked for
    consent on the first sign-in, then the code comes back."""

    def signed_in(self, browser, scope="openid offline_access"):
        from strong_authentication import encode, sha256
        import secrets
        verifier = encode(secrets.token_bytes(32))
        parameters = {
            "response_type": "code", "client_id": self.client_id, "redirect_uri": self.redirect_uri,
            "scope": scope, "state": encode(secrets.token_bytes(12)), "nonce": encode(secrets.token_bytes(12)),
            "code_challenge": encode(sha256(verifier.encode())), "code_challenge_method": "S256",
            "prompt": "consent",
        }
        answer = browser.call("GET", f"/tenants/{self.tenant}/oauth2/authorize?" + urllib.parse.urlencode(parameters))
        check(answer.headers.get("Location") == f"/tenants/{self.tenant}/account/consent",
              f"{self.name} is not the tenant's own: the browser is sent to the consent page")
        # The consent page names the application, and gives the session's CSRF
        # token the answer carries.
        question = browser.call("GET", f"/tenants/{self.tenant}/interaction/consent")
        check(question.status == 200 and question.json().get("application") == self.name,
              f"the consent page asks about {self.name}")
        allowed = browser.call("POST", f"/tenants/{self.tenant}/interaction/consent", {"decision": "allow"})
        check(allowed.status == 200, f"the person allows {self.name} (answered {allowed.status})")
        resumed = browser.call("GET", allowed.json()["continue"])
        back = query_of(resumed.headers.get("Location", ""))
        check(back.get("state") == parameters["state"] and "code" in back, f"{self.name} gets a code")
        answer = post_form(f"{SERVER}/tenants/{self.tenant}/oauth2/token",
                           {"grant_type": "authorization_code", "code": back["code"],
                            "redirect_uri": self.redirect_uri, "code_verifier": verifier}, self.basic())
        check(answer.status == 200 and "refresh_token" in answer.json(),
              f"{self.name} redeems the code, with a refresh token")
        tokens = answer.json()
        return tokens, self.checked(tokens["id_token"], f"the ID token of {self.name}")


def introspected(application, token):
    answer = post_form(f"{SERVER}/tenants/{application.tenant}/oauth2/introspect", {"token": token}, application.basic())
    return answer.status == 200 and answer.json().get("active") is True


def refreshed(application, token):
    return post_form(f"{SERVER}/tenants/{application.tenant}/oauth2/token",
                     {"grant_type": "refresh_token", "refresh_token": token}, application.basic())


def names_in(document):
    """Every name of a field in a document, at any depth."""
    if isinstance(document, dict):
        return set(document) | {name for value in document.values() for name in names_in(value)}
    if isinstance(document, list):
        return {name for value in document for name in names_in(value)}
    return set()


def no_secret_in(document, what):
    # The names of fields alone: "password" is also a way a session was
    # signed in, which the export rightly says.
    names = names_in(document)
    found = [name for name in SECRET_NAMES if name in names]
    check(not found, f"{what} holds no secret" + (f": {found}" if found else ""))


# ---------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------

def two_tenants(tenant, other, suffix):
    step("Two tenants, their operators, and the development provider")
    for slug, name in [(tenant, "Acme"), (other, "Globex")]:
        said = cli("tenant", "create", "--slug", slug, "--name", name)
        check(said.startswith(f"created {slug} "), f"the command-line tool created {slug}")
        cli("keys", "rotate", "--tenant", slug)
    said = cli("provider", "add", "--tenant", tenant, "--alias", "development",
               "--name", "Development provider", "--issuer", "http://provider:9400", "--client-id", "hodor",
               environment=["HODOR_PROVIDER_CLIENT_SECRET=development-client-secret"])
    check(said.startswith("created development enabled"), f"{tenant} offers the development provider")
    operator, _ = bootstrap(tenant, f"operator-{suffix}@example.com")
    other_operator, _ = bootstrap(other, f"operator-{suffix}@example.org")
    return operator, other_operator


def an_administrator_in_the_console(operator, suffix):
    step("Ana, an administrator in the console")
    address = f"ana-{suffix}@example.com"
    ana = a_person(operator, address, "Ana Lima")
    _, made = bootstrap(operator.tenant, address)
    check(made == ana, "hodor-cli admin bootstrap makes Ana an administrator")
    console = TaggedConsole(operator.tenant, signed_in(operator.tenant, address))
    me = console.me()
    check("tenant_administrator" in me["roles"] and me["console_session"]["state"] == "active",
          "the console's GET /me: an administrator, with an administrator session active")
    return ana, console


def clients_of_every_kind(console, suffix):
    step("From the console: clients of every kind, with their settings")
    travel_site = f"https://travel-{suffix}.example.com"
    travel = console.call("POST", "/applications", {"name": "Travel", "first_party": False})
    check(travel["first_party"] is False, "Travel is registered, not the tenant's own: people are asked for consent")
    web = console.call("POST", f"/applications/{travel['id']}/clients", {
        "name": "Travel web", "type": "confidential", "authentication_method": "client_secret_basic",
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code", "code id_token"],
        "redirect_uris": [f"{travel_site}/callback"], "post_logout_redirect_uris": [f"{travel_site}/signed-out"],
        "allowed_scopes": ["openid", "profile", "email", "offline_access"],
        "backchannel_logout_uri": f"{RECEIVER_INSIDE}/{console.tenant}/travel",
        "backchannel_logout_session_required": True, "id_token_signed_response_alg": "ES256",
        "token_policy": {"access_token_seconds": 600}, "default_max_age": 3600, "require_auth_time": True,
        "allowed_origins": [travel_site],
    })
    check(web["client_secret"] and web["response_types"] == ["code", "code id_token"]
          and web["token_policy"]["access_token_seconds"] == 600,
          "a web client: two response types, back-channel logout, ES256, a lifetime, an origin; its secret shown once")
    browser_client = console.call("POST", f"/applications/{travel['id']}/clients", {
        "name": "Travel in the browser", "type": "public", "authentication_method": "none",
        "grant_types": ["authorization_code"], "redirect_uris": [f"{travel_site}/app"], "require_pkce": True,
        "allowed_origins": [travel_site], "allowed_scopes": ["openid"],
    })
    check("client_secret" not in browser_client and browser_client["require_pkce"] is True,
          "a public client in the browser: PKCE, and no secret")
    machine = console.call("POST", f"/applications/{travel['id']}/clients", {
        "name": "Travel batch", "type": "confidential", "grant_types": ["client_credentials"],
        "allowed_scopes": ["authz:evaluate"],
    })
    check(machine["client_secret"], "a client that acts as itself, with client credentials")
    bank = console.call("POST", f"/applications/{travel['id']}/clients", {
        "name": "Travel payments", "type": "confidential", "security_profile": "fapi2_security",
        "authentication_method": "private_key_jwt", "grant_types": ["authorization_code", "refresh_token"],
        "redirect_uris": [f"{travel_site}/payments"], "allowed_scopes": ["openid", "offline_access"],
        "require_pushed_authorization_requests": True, "dpop_bound_access_tokens": True,
    })
    key = console.call("POST", f"/clients/{bank['id']}/keys", {"jwk": Key("payments-1").jwk})
    check(bank["security_profile"] == "fapi2_security" and bank["require_pkce"] is True
          and bank["dpop_bound_access_tokens"] is True and key,
          "a client held to the FAPI 2.0 Security Profile: private_key_jwt with a key of its own, pushed requests, DPoP")
    mapper = console.call("POST", f"/clients/{web['id']}/claim-mappers",
                          {"claim": "teams", "targets": ["id_token", "userinfo"], "source": {"kind": "groups"}})
    check(mapper["claim"] == "teams", "a claim mapper writes the person's groups into Travel web's tokens")

    read, tag = console.read(f"/clients/{web['id']}")
    no_secret_in(read, "the page of a client")
    listed, _ = console.read(f"/applications/{travel['id']}/clients")
    no_secret_in(listed, "the list of the application's clients")
    changed = console.change("PATCH", f"/clients/{web['id']}", {"token_policy": {"access_token_seconds": 300}}, tag)
    check(changed["token_policy"]["access_token_seconds"] == 300,
          "a change of the client is sent with the tag of the read the screen showed, If-Match")
    stale = console.tagged("PATCH", f"/clients/{web['id']}", {"default_max_age": 60}, tag)
    check(stale.status == 412, f"the same tag again, now stale, changes nothing: 412 {stale.code}")
    payroll = console.call("POST", "/applications", {"name": "Payroll", "first_party": True})
    payroll_site = f"https://payroll-{suffix}.example.com"
    payroll_web = console.call("POST", f"/applications/{payroll['id']}/clients", {
        "name": "Payroll web", "type": "confidential", "grant_types": ["authorization_code"],
        "redirect_uris": [f"{payroll_site}/callback"], "allowed_scopes": ["openid"],
    })
    shown("Payroll, the tenant's own application, has a web client too")
    return (travel, machine,
            ThirdPartyApplication(console.tenant, "Travel", web["id"], web["client_secret"], f"{travel_site}/callback"),
            SectorApplication(console.tenant, "Payroll", payroll_web["id"], payroll_web["client_secret"],
                              f"{payroll_site}/callback"))


def policy_files(package):
    """A module that allows reading and nothing else, and its test, in the same package."""
    module = (f"package {package}\n\ndefault decision := {{\"allow\": false}}\n\n"
              'decision := {"allow": true} if input.action == "read"\n')
    test = (f"package {package}\n\n"
            'test_reading_is_allowed if decision.allow with input as {"action": "read"}\n')
    return module, test


def waited(console, number, state):
    def look():
        version, _ = console.read(f"/policy-versions/{number}")
        if version["state"] == "rejected":
            raise Failed(f"version {number} was rejected: {version.get('report')}")
        return version if version["state"] == state else None
    return until(f"version {number} to be {state}", look, seconds=120)


def a_published_policy(console, ana, travel, machine, suffix, directory, started):
    step("From the console: a role given, a resource server bound, a policy drafted and simulated")
    tenant = console.tenant
    authorization_api = console.call("POST", "/applications", {"name": "Authorization API", "first_party": True})
    console.call("POST", "/resource-servers", {
        "application_id": authorization_api["id"], "audience": API, "name": "Authorization API",
        "scopes": [{"name": "authz:evaluate", "description": "Ask for decisions"}],
    })
    audience = f"https://travel-{suffix}.example.com/api"
    server = console.call("POST", "/resource-servers", {
        "application_id": travel["id"], "audience": audience, "name": "Travel API",
        "scopes": [{"name": "trips:read", "description": "Read trips"}],
    })
    console.call("PUT", f"/resource-servers/{server['id']}/permissions/trip:approve", {"description": "Approve a trip"})
    console.call("PUT", f"/resource-servers/{server['id']}/roles/approver", {"permissions": [{"name": "trip:approve"}]})
    console.call("POST", "/role-assignments", {"principal": {"kind": "user", "id": ana},
                                               "role": {"namespace": audience, "name": "approver"}})
    held, _ = console.read(f"/users/{ana}/role-assignments")
    check([item["role"]["name"] for item in held["items"]] == ["approver"], "Ana is given the role approver")

    keys = cli("policy-agent", "signing-key")
    private = keys[:keys.index("-----BEGIN PUBLIC KEY-----")]
    public = keys[keys.index("-----BEGIN PUBLIC KEY-----"):]
    with open(os.path.join(directory, "signing.pem"), "w", encoding="utf-8") as file:
        file.write(private)
    # The policy is the tenant's own, written in the console: it runs only in
    # an instance of the tenant's own, never a shared one (Decision 0010).
    name = f"acme-{suffix}"
    credential = cli("policy-agent", "instance", "add", "--name", name, "--tenant", tenant).splitlines()[-1].strip()
    bundle = cli("policy-agent", "bundle-name", "--tenant", tenant)
    package = cli("policy-agent", "bundle-name", "--tenant", tenant, "--namespace", audience)
    with open(os.path.join(directory, "config.yaml"), "w", encoding="utf-8") as file:
        file.write(configuration(credential, bundle, public))
    shutil.copy(os.path.join(REPOSITORY, "deploy", "open-policy-agent", "decision-log-mask.rego"), directory)
    for mounted in ("signing.pem", "config.yaml", "decision-log-mask.rego"):
        os.chmod(os.path.join(directory, mounted), 0o644)
    agent = PolicyAgent(name, directory)
    # Stopped at the end, whether the demonstration passes or stops.
    started.append(agent)
    agent.start(stack_network())
    binding = console.call("PUT", f"/resource-servers/{server['id']}/binding",
                           {"engine": "open_policy_agent", "time_limit_milliseconds": 1000})
    check(binding["engine"] == "open_policy_agent", "Travel API is bound to Open Policy Agent")

    module, test = policy_files(package)
    drafted = console.call("POST", "/policy-versions", {"files": [
        {"path": "travel/policy.rego", "contents": module},
        {"path": "travel/policy_test.rego", "contents": test},
    ]})
    number = drafted["number"]
    check(drafted["state"] in ("draft", "validating"), f"the policy editor drafts version {number}")
    console.call("POST", f"/policy-versions/{number}:validate", expected=(202,))
    waited(console, number, "validated")
    simulation = console.call("POST", f"/policy-versions/{number}/simulations", {
        "resource_server_id": server["id"], "inputs": [{"action": "read"}, {"action": "delete"}]},
        expected=(200, 201, 202))

    def simulated():
        found, _ = console.read(f"/policy-simulations/{simulation['simulation_id']}")
        return found if found["state"] != "waiting" else None

    result = until("the simulation", simulated, seconds=120)
    check(result["state"] == "done" and len(result["results"]) == 2, "the draft is simulated against two inputs")
    console.call("POST", f"/policy-versions/{number}:test", expected=(202,))
    tested = waited(console, number, "tested")
    shown(f"version {number} is tested: {len(tested['report']['tests'])} test passed")
    refused_publish = console.raw("POST", f"/policy-versions/{number}:publish")
    check(refused_publish.status in (404, 405),
          f"publishing is not an operation of the console interface: {refused_publish.status}")

    step("Published with hodor-cli, and seen live in the console")
    shown(cli("policy", "publish", "--tenant", tenant, "--version", str(number),
              volumes=[f"{directory}:/operator:ro"],
              environment=["HODOR_OPEN_POLICY_AGENT_SIGNING_KEY_FILE=/operator/signing.pem"]))

    def live():
        status, _ = console.read("/policy-status")
        latest = status.get("latest") or {}
        mine = [item for item in status["instances"] if item["instance"] == name]
        return status if latest.get("version") == number and mine and mine[0]["current"] else None

    status = until(f"{name} to run version {number}", live, seconds=90)
    check(status["latest"]["revision"] == 1,
          f"the console reads revision 1, version {number}, run by every instance: {name} is current")

    step("The record of decisions, in the console")
    token = token_for(tenant, {"id": machine["id"], "secret": machine["client_secret"]}, "authz:evaluate")
    answer = evaluate(tenant, token, {"type": "user", "id": ana}, "read", {"type": "trip", "id": "trip-7"})
    check(answer.status == 200 and answer.json().get("decision") == "ALLOW",
          f"Travel batch asks whether Ana may read a trip: {answer.json().get('decision')} "
          f"{answer.json().get('reason')}")

    def recorded():
        found, _ = console.read("/decisions?" + urllib.parse.urlencode({"namespace": audience, "limit": 50}))
        return [item for item in found["items"] if item["subject"] == {"kind": "user", "id": ana}] or None

    items = until("the decision in the record", recorded, seconds=90)
    check(items[0]["effect"] == "allow" and items[0]["reason"] == "policy_allowed",
          "the console reads the decision: allow, policy_allowed, about Ana")
    return agent, name


def security_and_directory(console, ana, bia_name):
    step("From the console: a signing key rotated, a person's claims and attributes, a member chosen by name")
    versions, tag = console.read("/keys/sig")
    before = len(versions["items"])
    console.change("POST", "/keys/sig:rotate", {}, tag)
    versions, _ = console.read("/keys/sig")
    states = [version["state"] for version in versions["items"]]
    check(len(versions["items"]) == before + 1 and states[0] == "active",
          f"the signing key is rotated: {len(versions['items'])} versions, the newest active, {states}")
    person, tag = console.read(f"/users/{ana}")
    console.change("PUT", f"/users/{ana}/claims", {"given_name": "Ana", "family_name": "Lima"}, tag)
    console.call("PUT", "/custom-attributes/department", {"type": "text", "display_name": "Department"})
    person, tag = console.read(f"/users/{ana}")
    console.change("PUT", f"/users/{ana}/attributes", {"department": "Travel desk"}, tag)
    person, _ = console.read(f"/users/{ana}")
    check(person["claims"].get("family_name") == "Lima" and person["attributes"].get("department") == "Travel desk",
          "Ana's standard claims and her custom attribute department are saved")
    group = console.call("POST", "/groups", {"name": "Travel desk"})
    found, _ = console.read("/users?" + urllib.parse.urlencode({"search": bia_name.split()[0]}))
    chosen = [user for user in found["items"] if user.get("display_name") == bia_name]
    check(len(chosen) == 1, f"searching the people for {bia_name.split()[0]} finds {bia_name}")
    console.call("POST", f"/groups/{group['id']}/members", {"kind": "user", "id": chosen[0]["id"]})
    members, _ = console.read(f"/groups/{group['id']}/members")
    check([member["id"] for member in members["items"]] == [chosen[0]["id"]],
          f"{bia_name}, chosen by name, is a member of Travel desk")
    providers, _ = console.read("/identity-providers")
    provider, _ = console.read(f"/identity-providers/{providers['items'][0]['id']}")
    no_secret_in(provider, "the page of the identity provider")


def provider_code(redirect, subject, email):
    """What the development provider sends back once the person says who they are there."""
    sent = query_of(redirect)
    provider = redirect.split("/authorize", 1)[0]
    decided = post_form(f"{provider}/authorize/decision", {
        **{name: sent[name] for name in ("redirect_uri", "state", "nonce", "code_challenge",
                                          "code_challenge_method")},
        "subject": subject, "email": email, "email_verified": "true", "name": "Bia Example", "decision": "allow",
    })
    back = query_of(decided.headers.get("Location", ""))
    check(decided.status == 303 and "code" in back, "the provider sends the browser back with a code")
    return {"code": back["code"], "state": back["state"]}


def the_account_pages(tenant, address, bia, travel, payroll, suffix):
    step("Bia's account pages: two sessions and the applications of each")
    first = signed_in(tenant, address)
    travel_tokens, travel_identity = travel.signed_in(first)
    payroll_tokens, _ = payroll.signed_in(first)
    second = signed_in(tenant, address)
    first_id = first.call("GET", f"/tenants/{tenant}/interaction/session").json()["session_id"]
    second_id = second.call("GET", f"/tenants/{tenant}/interaction/session").json()["session_id"]
    listed = first.call("GET", f"/tenants/{tenant}/interaction/sessions").json()["sessions"]
    applications = {one["session_id"]: sorted(app["application"] for app in one["applications"]) for one in listed}
    shown(f"her sessions and their applications: {applications}")
    # She has a third session: the one choosing her password signed her in to.
    others = [names for session, names in applications.items() if session not in (first_id, second_id)]
    check(applications.get(first_id) == ["Payroll", "Travel"] and applications.get(second_id) == []
          and all(names == [] for names in others),
          "she sees her sessions: Travel and Payroll signed in with the first, none with the second "
          "or the one choosing her password began")

    step("One application signed out, the other session ended")
    before = len(received(f"/{tenant}/travel"))
    out = first.call("DELETE", f"/tenants/{tenant}/interaction/sessions/{first_id}/applications/{travel.client_id}")
    check(out.status == 204, "she signs Travel out of her first session")
    delivery = until("Travel's logout token", lambda: received(f"/{tenant}/travel")[before:] or None)[0]
    claims = travel.checked(urllib.parse.parse_qs(delivery["body"])["logout_token"][0], "the logout token")
    check(claims.get("sid") == travel_identity["sid"], "Travel is told through the back channel, for that session")
    check(refreshed(travel, travel_tokens["refresh_token"]).status == 400, "Travel's refresh token no longer works")
    check(introspected(payroll, payroll_tokens["access_token"]), "Payroll's access token is still active")
    listed = first.call("GET", f"/tenants/{tenant}/interaction/sessions").json()["sessions"]
    check([sorted(app["application"] for app in one["applications"]) for one in listed
           if one["session_id"] == first_id] == [["Payroll"]], "the first session keeps Payroll")
    ended = first.call("DELETE", f"/tenants/{tenant}/interaction/sessions/{second_id}")
    check(ended.status == 204 and second.call("GET", f"/tenants/{tenant}/interaction/session").status == 401,
          "she ends her second session from the first: that browser is signed out")

    step("A consent withdrawn")
    consents = first.call("GET", f"/tenants/{tenant}/interaction/consents").json()["consents"]
    check([consent["application"] for consent in consents] == ["Travel"], "her consent to Travel stands")
    withdrawn = first.call("DELETE", f"/tenants/{tenant}/interaction/consents/{travel.client_id}")
    history = first.call("GET", f"/tenants/{tenant}/interaction/consents/history").json()["entries"]
    check(withdrawn.status == 204 and history[0]["action"] == "withdrawn" and history[0]["by"] == "person",
          "she withdraws it, and the history says so")

    step("A second way in, linked after proving both")
    # Her subject at the provider. The export never holds it, so it is no
    # part of her address, which the export does hold.
    subject = f"provider-subject-{suffix}"
    check(rejected(through_openid(Browser(), tenant, subject, address)),
          "at the provider, with her address vouched for, nobody is let in: an address alone links nothing")
    begun = first.call("POST", f"/tenants/{tenant}/interaction/links/development")
    check(begun.status == 200, "signed in a moment ago, she begins linking the development provider")
    linked = first.call("POST", f"/tenants/{tenant}/interaction/links/development/callback",
                        provider_code(begun.json()["redirect"], subject, address))
    check(linked.status == 200 and linked.json().get("status") == "linked", "she proves who she is there: linked")
    through = Browser()
    check(completed(through_openid(through, tenant, subject, address)) and who(through, tenant) == bia,
          "she now signs in through the provider, as herself")

    step("Her data")
    # The download is a GET that carries the session's CSRF token, as the
    # account page sends it: a link elsewhere cannot start it.
    downloaded = first.call("GET", f"/tenants/{tenant}/interaction/data", headers={"X-CSRF-Token": first.csrf_token})
    export = downloaded.json()
    check(downloaded.status == 200 and export.get("export") == "hodor.personal_data.v1"
          and export["person"]["id"] == bia and "attachment" in downloaded.headers.get("Content-Disposition", ""),
          f"she downloads her data, hodor.personal_data.v1 (answered {downloaded.status})")
    check(len(export["sessions"]) >= 2 and export["linked_identities"][0]["provider"] == "development"
          and any(entry["action"] == "withdrawn" for entry in export["consent_history"])
          and export["audit_records"]["records"],
          "it holds her sessions, her link, her consents' history and the audit records about her")
    no_secret_in(export, "the export")
    check(subject not in json.dumps(export), "and not her subject at the provider")
    return first, export


def the_export_by_an_administrator(console, bia, other_bia):
    step("Her data, by an administrator, on her request, after a recent sign-in")
    asked = console.raw("GET", f"/users/{bia}/export")
    check(asked.status == 401 and asked.code == "console.step_up_required"
          and asked.json().get("max_age") == 300,
          "Ana signed in six minutes ago: the export, of level 2, asks for a sign-in of the last five minutes")
    steps = console.step_up()
    shown(f"she proves who she is in the console: {steps}")
    export, _ = console.read(f"/users/{bia}/export")
    check(export["person"]["id"] == bia, "the console downloads the same document")
    check(other_bia not in json.dumps(export), "neither export holds the person of the other tenant with her address")


def the_deletion(console, tenant, address, bia):
    step("Her account's deletion, cancelled by signing in")
    browser = signed_in(tenant, address)
    grace = browser.call("GET", f"/tenants/{tenant}/interaction/deletion").json()
    asked = browser.call("POST", f"/tenants/{tenant}/interaction/deletion", {"confirmation": "delete"})
    check(asked.status == 202 and "__Secure-hodor_session" not in browser.cookies,
          f"she asks; due {asked.json().get('due_at')}, after the tenant's {grace['grace_days']} days, "
          "and every session of hers ended")
    person, _ = console.read(f"/users/{bia}")
    check(person.get("deletion_due_at"), "the console shows the deletion due")
    signed_in(tenant, address)
    person, _ = console.read(f"/users/{bia}")
    check(person.get("deletion_due_at") is None, "she signs in within the grace: the deletion is cancelled")

    step("Her account's deletion, carried out after the tenant's grace")
    retention, tag = console.read("/retention")
    console.change("PUT", "/retention", {**retention, "account_deletion_grace_days": 1}, tag)
    browser = signed_in(tenant, address)
    asked = browser.call("POST", f"/tenants/{tenant}/interaction/deletion", {"confirmation": "delete"})
    check(asked.status == 202, f"the tenant's grace set to one day in the console, she asks again: due "
                               f"{asked.json().get('due_at')}")
    in_tenant(tenant, f"UPDATE identity.\"user\" SET deletion_due_at = now() - interval '1 minute' "
                      f"WHERE id = '{bia}';")
    shown("the script moves the deletion date into the past, standing in for the day")

    def deleted():
        found, _ = console.read(f"/users/{bia}")
        return found if found["status"] == "deleted" else None

    person = until("the worker's deletion", deleted, seconds=150)
    # A person's claims always say whether the phone number is verified:
    # false, once nothing is left.
    kept = {name: value for name, value in person.get("claims", {}).items() if value}
    kept.update({name: person[name] for name in ("identifiers", "display_name") if person.get(name)})
    check(not kept, "the worker deleted her: no identifier, no name, no claim is left" + (f": {kept}" if kept else ""))
    check(not completed(Browser().sign_in(tenant, address, PASSWORD)), "her password signs nobody in")
    newest = {"filter[target]": bia, "sort": "-sequence", "limit": 200}
    about_her = {"identity.deletion_requested", "identity.deletion_cancelled", "identity.user_deleted"}

    # The audit log is written from the outbox, a moment after the worker's
    # deletion: the record of the deletion may follow the person's state.
    def recorded():
        records, _ = console.read("/audit-records?" + urllib.parse.urlencode(newest))
        actions = {record["action"] for record in records["items"]}
        return records if about_her <= actions else None

    records = until("the audit records about her", recorded)
    actions = {record["action"] for record in records["items"]}
    check(about_her <= actions, "the audit log keeps the records about her: requested, cancelled, deleted")
    check(address not in json.dumps(records), "and names her by her identifier alone, never her address")


def tenants_apart(console, other_operator, other, address, bia, other_bia):
    step("Tenants apart")
    check(completed(Browser().sign_in(other, address, PASSWORD)),
          f"the person with the same address in {other} still signs in")
    refused(request("GET", f"{SERVER}/tenants/{other}/api/v1/administration/users/{bia}/export", None, other_operator.headers),
            404, "identity.user_not_found", "the other tenant's administrator cannot export her")
    status = other_operator.call("GET", "/policy-status")
    check(not status.get("latest"), "the other tenant has no policy published")
    cookie = console.browser.call("GET", f"/tenants/{other}/console/api/users/{other_bia}/export")
    check(cookie.status == 401, "Ana's console cookie is not authenticated at the other tenant's console")


def main():
    sys.stdout.reconfigure(line_buffering=True)
    suffix = format(int(time.time() * 1000), "x")
    tenant, other = f"acme-{suffix}", f"globex-{suffix}"
    directory = tempfile.mkdtemp(prefix="hodor-consoles-")
    # The containers run as users of their own, which must read what is
    # mounted from here; it is this run's alone and removed at the end.
    os.chmod(directory, 0o755)
    started = []
    try:
        operator, other_operator = two_tenants(tenant, other, suffix)
        ana, console = an_administrator_in_the_console(operator, suffix)
        bia_address = f"bia-{suffix}@example.com"
        bia = a_person(operator, bia_address, "Bia Souza")
        other_bia = a_person(other_operator, bia_address, "Bia Souza")
        travel, machine, travel_web, payroll_web = clients_of_every_kind(console, suffix)
        a_published_policy(console, ana, travel, machine, suffix, directory, started)
        security_and_directory(console, ana, "Bia Souza")
        the_account_pages(tenant, bia_address, bia, travel_web, payroll_web, suffix)
        sign_in_moved_back(tenant, ana, 6)
        the_export_by_an_administrator(console, bia, other_bia)
        the_deletion(console, tenant, bia_address, bia)
        tenants_apart(console, other_operator, other, bia_address, bia, other_bia)
    except Failed as failure:
        print(f"\nThe demonstration stopped: {failure}", file=sys.stderr)
        for agent in started:
            # What the instance said last, for whoever reads why it stopped.
            logs = subprocess.run(["docker", "logs", "--tail", "15", agent.container],
                                  capture_output=True, text=True, check=False)
            print(logs.stdout + logs.stderr, file=sys.stderr)
        sys.exit(1)
    finally:
        for agent in started:
            agent.stop()
        shutil.rmtree(directory, ignore_errors=True)
    print("\nThe demonstration of Milestone 23 passed.")


if __name__ == "__main__":
    main()
