#!/usr/bin/env python3
"""The demonstration of Milestone 14: answers through the browser.

Runs against the development stack and does what an administrator, four
applications and a person would do: a single-page application asks for an
ID token alone and finds the person's name in it, as no access token comes
with it; a web application asks for a code and an ID token together, checks
`c_hash` against the code and redeems it; an application that is not
marked asks for an access token through the browser and is refused, is
marked by the administrator, which the security posture then shows, gets a
token that lives five minutes at most and no refresh token, and loses the
finding when the mark is removed; an answer is posted to an application by
Hodor's own page of `form_post`; UserInfo answers an application that asks
for it signed; and nothing of one tenant's answers is anything at another.
Every answer is checked; the first one that is not what it should be stops
the demonstration with a non-zero exit status.

    docker compose -f deploy/docker/compose.yaml up --build --wait
    python3 deploy/demo/answers_through_the_browser.py

It needs Python 3 and Docker, and nothing outside the standard library. The
applications are played by the script, as in the demonstration of
Milestone 4: they register redirect addresses nobody listens on, and read
where the browser is sent, in the fragment or in the form Hodor's page
would post. See docs/operations/quick-start.md.
"""

import base64
import html.parser
import io
import json
import secrets
import sys
import time
import urllib.parse

from demo import SERVER, Failed, check, cli, request, shown, step
from external_identities import post_form
from strong_authentication import REDIRECT_URI, Application, decode, encode, sha256
from what_was_left_out import a_person, bootstrap, signed_in

ALL_TYPES = ["code", "id_token", "code id_token", "none", "token", "id_token token", "code token",
             "code id_token token"]


# ---------------------------------------------------------------------------
# What the applications read
# ---------------------------------------------------------------------------

def fragment_of(location):
    """The parameters of the fragment the browser was sent back with."""
    check(location.startswith(REDIRECT_URI) and "#" in location,
          "the browser was sent back to the application with the answer in the fragment"
          + ("" if "#" in location else f" (sent to {location})"))
    return dict(urllib.parse.parse_qsl(location.split("#", 1)[1]))


def marked_clients_of(findings):
    """The findings of the posture about clients marked for access tokens
    answered through the browser. The posture holds others too, such as each
    administrator without a security key or a passkey (Decision 0115)."""
    return [item for item in findings if item.get("check") == "client_marked_for_browser_access_tokens"]


def left_half_hash(value):
    """`c_hash` or `at_hash` of `value` for an ID token signed with ES256:
    the left half of its SHA-256, in base64url."""
    return encode(sha256(value.encode())[:16])


class Form(html.parser.HTMLParser):
    """The one form of Hodor's page of `form_post`: where it posts and what."""

    def __init__(self):
        super().__init__()
        self.action = None
        self.fields = {}
        self.forms = 0
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "form":
            self.forms += 1
            self.action = attributes.get("action")
        elif tag == "input" and attributes.get("type") == "hidden":
            self.fields[attributes.get("name")] = attributes.get("value")
        elif tag == "script":
            self.scripts.append(attributes)


class BrowserApplication(Application):
    """A client of the tenant that is answered through the browser."""

    def __init__(self, tenant, name, client_id, secret=None):
        super().__init__(tenant, client_id, secret)
        self.name = name

    def ask(self, browser, response_type, scope="openid", **extra):
        """Sends a signed-in browser to the authorization endpoint for
        `response_type`, with a nonce and, when a code may come, PKCE.
        Answers Hodor's answer, the parameters and the verifier."""
        verifier = encode(secrets.token_bytes(32))
        parameters = {"response_type": response_type, "client_id": self.client_id, "redirect_uri": REDIRECT_URI,
                      "scope": scope, "state": encode(secrets.token_bytes(12)),
                      "nonce": encode(secrets.token_bytes(12)), **extra}
        if "code" in response_type.split():
            parameters |= {"code_challenge": encode(sha256(verifier.encode())), "code_challenge_method": "S256"}
        answer = browser.call("GET", f"/tenants/{self.tenant}/oauth2/authorize?" + urllib.parse.urlencode(parameters))
        return answer, parameters, verifier

    def identity(self, token, parameters):
        """The claims of an ID token, its signature checked against the
        tenant's key set, its nonce the request's."""
        claims = self.checked(token, f"the ID token of {self.name}")
        check(claims.get("nonce") == parameters["nonce"] and claims.get("aud") in (self.client_id, [self.client_id]),
              f"the ID token is for {self.name}, with the nonce of the request")
        return claims

    def redeem(self, code, verifier):
        basic = base64.b64encode(
            f"{urllib.parse.quote(self.client_id)}:{urllib.parse.quote(self.secret)}".encode()).decode()
        answer = post_form(f"{SERVER}/tenants/{self.tenant}/oauth2/token",
                           {"grant_type": "authorization_code", "code": code,
                            "redirect_uri": REDIRECT_URI, "code_verifier": verifier},
                           {"Authorization": f"Basic {basic}"})
        check(answer.status == 200 and "access_token" in answer.json(),
              f"{self.name} redeems the code" + ("" if answer.status == 200 else f" (answered {answer.status} {answer.text})"))
        return answer.json()


def userinfo_of(tenant, access):
    return request("GET", f"{SERVER}/tenants/{tenant}/oauth2/userinfo", headers={"Authorization": f"Bearer {access}"})


# ---------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------

def two_tenants_and_a_person(tenant, other, suffix, ana):
    step("Two tenants, their administrators, and a person")
    administrators = []
    for slug, name in [(tenant, "Acme"), (other, "Globex")]:
        said = cli("tenant", "create", "--slug", slug, "--name", name)
        check(slug in said, f"the command-line tool created {slug}")
        cli("keys", "rotate", "--tenant", slug)
        administrators.append(bootstrap(slug, f"operator-{suffix}@{slug}.example.com"))
    admin, other_admin = administrators
    a_person(admin, ana, "Ana Lima")
    return admin, other_admin


def what_discovery_says(tenant):
    step("What discovery says the browser may carry")
    said = request("GET", f"{SERVER}/tenants/{tenant}/.well-known/openid-configuration").json()
    shown(f"response_types_supported: {said.get('response_types_supported')}")
    check(set(ALL_TYPES) <= set(said.get("response_types_supported", [])),
          "every response type, the four that return an access token among them")
    check({"query", "fragment", "form_post"} <= set(said.get("response_modes_supported", [])),
          "the query, the fragment and form_post")
    check({"authorization_code", "implicit"} <= set(said.get("grant_types_supported", [])),
          "the implicit grant beside the code")
    check({"ES256", "RS256", "PS256", "EdDSA"} <= set(said.get("userinfo_signing_alg_values_supported", [])),
          "UserInfo signed with any of the four algorithms")


def an_id_token_alone(admin, browser):
    step("An ID token alone, for a single-page application")
    application = admin.call("POST", "/applications", {"name": "Travel", "first_party": True})
    client = admin.call("POST", f"/applications/{application['id']}/clients", {
        "name": "Travel in the browser", "type": "public", "grant_types": ["authorization_code"],
        "response_types": ["id_token"], "redirect_uris": [REDIRECT_URI], "allowed_scopes": ["openid", "profile"]})
    check(client.get("response_types") == ["id_token"], "Travel is answered with an ID token, and nothing else")
    travel = BrowserApplication(admin.tenant, "Travel", client["id"])
    answer, parameters, _ = travel.ask(browser, "id_token", scope="openid profile")
    back = fragment_of(answer.headers.get("Location", ""))
    shown(f"the fragment holds: {sorted(back)}")
    check("access_token" not in back and "code" not in back and back.get("state") == parameters["state"],
          "an ID token and the state, no code and no access token")
    identity = travel.identity(back["id_token"], parameters)
    shown(f"the ID token: name {identity.get('name')}")
    check(identity.get("name") == "Ana Lima",
          "it holds her name: no access token came with it to ask UserInfo")
    answer, _, _ = travel.ask(browser, "id_token", response_mode="query")
    location = answer.headers.get("Location", "")
    check("id_token=" not in location and "error=invalid_request" in location,
          "an ID token is never put in the query: the request is refused")
    return back["id_token"]


def a_code_and_an_id_token(admin, browser):
    step("A code and an ID token together")
    application = admin.call("POST", "/applications", {"name": "Billing", "first_party": True})
    client = admin.call("POST", f"/applications/{application['id']}/clients", {
        "name": "Billing web", "type": "confidential", "grant_types": ["authorization_code"],
        "response_types": ["code", "code id_token"], "redirect_uris": [REDIRECT_URI],
        "allowed_scopes": ["openid", "profile"]})
    billing = BrowserApplication(admin.tenant, "Billing", client["id"], client["client_secret"])
    answer, parameters, verifier = billing.ask(browser, "code id_token")
    back = fragment_of(answer.headers.get("Location", ""))
    identity = billing.identity(back["id_token"], parameters)
    shown(f"c_hash {identity.get('c_hash')}, s_hash {identity.get('s_hash')}")
    check(identity.get("c_hash") == left_half_hash(back["code"]), "c_hash is the hash of the code that came with it")
    check(identity.get("s_hash") == left_half_hash(parameters["state"]), "s_hash is the hash of the request's state")
    tokens = billing.redeem(back["code"], verifier)
    redeemed = billing.identity(tokens["id_token"], parameters)
    check(redeemed.get("sub") == identity.get("sub"), "the code redeemed names the same person")
    return billing


def an_access_token_for_a_marked_client(admin, browser):
    step("An access token through the browser, for a marked client only")
    application = admin.call("POST", "/applications", {"name": "Notes", "first_party": True})
    client = admin.call("POST", f"/applications/{application['id']}/clients", {
        "name": "Notes in the browser", "type": "confidential", "grant_types": ["authorization_code"],
        "redirect_uris": [REDIRECT_URI], "allowed_scopes": ["openid", "profile"]})
    notes = BrowserApplication(admin.tenant, "Notes", client["id"], client["client_secret"])
    answer, _, _ = notes.ask(browser, "id_token token")
    back = fragment_of(answer.headers.get("Location", ""))
    check(back.get("error") == "unauthorized_client" and "access_token" not in back,
          "not marked: unauthorized_client, and no token")
    refused = admin.call("PATCH", f"/clients/{client['id']}", {"response_types": ["code", "id_token token"]},
                         expected=(422,))
    check(refused.get("code") == "oauth.client_response_types_invalid",
          "nor can it be given the type without the mark")

    marked = admin.call("PATCH", f"/clients/{client['id']}", {
        "response_types": ["code", "id_token token"], "browser_access_tokens": {"scopes": []}})
    mark = marked.get("browser_access_tokens") or {}
    shown(f"the mark: {mark}")
    check(mark.get("scopes") == [] and mark.get("marked_by", {}).get("kind") == "user",
          "the administrator marked it, and Hodor kept who did and when")
    findings = admin.call("GET", "/posture/findings").get("items", [])
    shown(f"the posture: {[(item['check'], item['severity'], item['object']['id']) for item in findings]}")
    marked_findings = marked_clients_of(findings)
    check(len(marked_findings) == 1 and marked_findings[0]["object"]["id"] == client["id"],
          "the security posture shows it as a finding")

    answer, parameters, _ = notes.ask(browser, "id_token token")
    back = fragment_of(answer.headers.get("Location", ""))
    shown(f"the fragment holds: {sorted(back)}, expires_in {back.get('expires_in')}")
    check("access_token" in back and back.get("token_type") == "Bearer" and "refresh_token" not in back,
          "an access token, and never a refresh token")
    check(0 < int(back.get("expires_in", "0")) <= 300, "the token lives five minutes at most")
    identity = notes.identity(back["id_token"], parameters)
    check(identity.get("at_hash") == left_half_hash(back["access_token"]),
          "at_hash is the hash of the access token that came with it")
    answered = userinfo_of(admin.tenant, back["access_token"])
    check(answered.status == 200 and answered.json().get("sub") == identity["sub"],
          "the token reads UserInfo for her")

    admin.call("PATCH", f"/clients/{client['id']}", {"response_types": ["code"], "browser_access_tokens": None})
    check(marked_clients_of(admin.call("GET", "/posture/findings").get("items", [])) == [],
          "with the mark removed, the finding is gone")
    answer, _, _ = notes.ask(browser, "id_token token")
    check(fragment_of(answer.headers.get("Location", "")).get("error") == "unauthorized_client",
          "and the type is refused again")
    return back["access_token"]


def an_answer_posted_as_a_form(browser, billing):
    step("An answer posted by Hodor's page of form_post")
    answer, parameters, verifier = billing.ask(browser, "code id_token", response_mode="form_post")
    check(answer.status == 200 and "text/html" in answer.headers.get("Content-Type", ""),
          "Hodor answers with a page of its own, not a redirect")
    headers = {name: answer.headers.get(name, "") for name in
               ["Cache-Control", "Referrer-Policy", "Content-Security-Policy", "X-Frame-Options"]}
    shown(f"Cache-Control {headers['Cache-Control']}, Referrer-Policy {headers['Referrer-Policy']}")
    check("no-store" in headers["Cache-Control"] and headers["Referrer-Policy"] == "no-referrer",
          "never kept in a cache, and no Referer sent")
    policy = headers["Content-Security-Policy"]
    check("default-src 'none'" in policy and "frame-ancestors 'none'" in policy and "sha256-" in policy,
          "its policy loads nothing, lets nobody frame it, and runs only its own script by its hash")
    form = Form()
    form.feed(answer.text)
    shown(f"posts to {form.action}: {sorted(form.fields)}")
    check(form.forms == 1 and form.action == REDIRECT_URI, "one form, posted to the application's address")
    check(all("src" not in script for script in form.scripts), "no script is loaded from anywhere")
    check(form.fields.get("state") == parameters["state"] and set(form.fields) == {"code", "id_token", "iss", "state"},
          "the code, the ID token, the issuer and the state, and nothing else, as the fields")
    identity = billing.identity(form.fields["id_token"], parameters)
    check(identity.get("c_hash") == left_half_hash(form.fields["code"]), "c_hash names the posted code")
    billing.redeem(form.fields["code"], verifier)


def a_signed_userinfo_answer(admin, browser, billing):
    step("UserInfo, signed")
    changed = admin.call("PATCH", f"/clients/{billing.client_id}", {"userinfo_signed_response_alg": "ES256"})
    check(changed.get("userinfo_signed_response_alg") == "ES256", "Billing asks for its UserInfo signed with ES256")
    answer, parameters, verifier = billing.ask(browser, "code id_token", scope="openid profile")
    back = fragment_of(answer.headers.get("Location", ""))
    tokens = billing.redeem(back["code"], verifier)
    answered = userinfo_of(billing.tenant, tokens["access_token"])
    check(answered.status == 200 and answered.headers.get("Content-Type", "").startswith("application/jwt"),
          "UserInfo answers a JSON Web Token")
    claims = billing.checked(answered.text, "the UserInfo answer")
    shown(f"the answer: iss {claims.get('iss')}, aud {claims.get('aud')}, name {claims.get('name')}")
    identity = billing.identity(back["id_token"], parameters)
    check(claims.get("aud") in (billing.client_id, [billing.client_id]) and claims.get("sub") == identity["sub"]
          and claims.get("iss") == identity["iss"] and claims.get("name") == "Ana Lima",
          "it names the tenant as its issuer, Billing as its audience, and the person of the ID token, by her name")
    return tokens["access_token"]


def nothing_of_it_at_another_tenant(other, identity_token, browser_token, signed_answer_token):
    step("Nothing of these answers is anything at another tenant")
    kid = json.loads(decode(identity_token.split(".")[0]))["kid"]
    keys = request("GET", f"{SERVER}/tenants/{other}/oauth2/jwks").json().get("keys", [])
    check(all(key.get("kid") != kid for key in keys), f"{other}'s key set names no key of the ID token")
    for token, what in [(browser_token, "the access token answered through the browser"),
                        (signed_answer_token, "the access token of the signed UserInfo")]:
        answered = userinfo_of(other, token)
        check(answered.status == 401, f"{what} is refused at {other}'s UserInfo")


def main():
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(line_buffering=True)
    suffix = format(int(time.time() * 1000), "x")
    tenant, other = f"acme-{suffix}", f"globex-{suffix}"
    ana = f"ana-{suffix}@example.com"
    try:
        admin, _ = two_tenants_and_a_person(tenant, other, suffix, ana)
        what_discovery_says(tenant)
        browser = signed_in(tenant, ana)
        identity_token = an_id_token_alone(admin, browser)
        billing = a_code_and_an_id_token(admin, browser)
        browser_token = an_access_token_for_a_marked_client(admin, browser)
        an_answer_posted_as_a_form(browser, billing)
        signed_answer_token = a_signed_userinfo_answer(admin, browser, billing)
        nothing_of_it_at_another_tenant(other, identity_token, browser_token, signed_answer_token)
    except Failed as failure:
        print(f"\nThe demonstration stopped: {failure}", file=sys.stderr)
        sys.exit(1)
    print("\nThe demonstration of Milestone 14 passed.")


if __name__ == "__main__":
    main()
