#!/usr/bin/env python3
"""The demonstration of Milestone 20: limits, origins and breached passwords.

Runs against the development stack and does what an administrator, a client
that guesses its secret, an application running in a browser and a person
would do. The administrator sets the tenant's own bounds on requests below
the installation's. A client that keeps sending a wrong secret to the token
endpoint is answered `429`, with `Retry-After` and the `RateLimit` headers,
once past its bound, and even its right secret is refused until the minute
ends, while the same guesses at another tenant are answered as before. A
second server started on the stack's database counts with the first: the
bound is reached by the requests of both. Pushed requests past a client's
bound, and codes by email asked for one address again and again, are
refused. An application in a browser calls the token endpoint and UserInfo
from the origin its client lists, and is answered with the cross-origin
headers; from another origin it is not. A person who registers with a
password of the stack's list of breached passwords is refused, and
registers with one of her own. Every answer is checked; the first one that
is not what it should be stops the demonstration with a non-zero exit
status.

    docker compose -f deploy/docker/compose.yaml up --build --wait
    python3 deploy/demo/limits_origins_and_breached_passwords.py

It needs Python 3 and Docker, and nothing outside the standard library. The
second server is started with `docker compose run` next to the stack, on
`HODOR_SECOND_SERVER_PORT` (8082 unless given), and removed at the end. The
stack reads its breached passwords from a list file and asks no service
outside: that a request to the range service carries five characters of the
hash and nothing else is shown by the server's tests. See
docs/operations/quick-start.md.
"""

import base64
import os
import secrets
import subprocess
import sys
import time
import urllib.parse

from authorization import Administrator
from demo import (
    SERVER, Browser, Failed, check, cli, compose, ended_signed_in, from_the_link, link_from_message, request, shown,
    step, until
)
from external_identities import completed, post_form, query_of
from strong_authentication import REDIRECT_URI, encode, sha256
from what_was_left_out import PASSWORD, a_person, message_ids, signed_in

SECOND_SERVER_PORT = os.environ.get("HODOR_SECOND_SERVER_PORT", "8082")
SECOND_SERVER = f"http://localhost:{SECOND_SERVER_PORT}"
# Its container's name, one per copy of the stack.
SECOND_SERVER_NAME = os.environ.get("COMPOSE_PROJECT_NAME", "hodor") + "-demonstration-second-server"
SPA = "https://spa.acme.example"
ELSEWHERE = "https://elsewhere.example"
# A password of the stack's list, deploy/docker/breached-passwords.txt.
BREACHED = "passwordpassword"


def bootstrap(tenant, operator):
    said = dict(line.split(" ", 1) for line in
                cli("admin", "bootstrap", "--tenant", tenant, "--email", operator).splitlines())
    check(said.get("role") == "tenant_administrator", f"{operator} is an administrator of {tenant}")
    return Administrator(tenant, said["token"])


def within_one_window(needed=20):
    """Waits, when the minute is about to end, for the next one: the counts
    of a step then all fall in one window."""
    second = time.time() % 60
    if second > 60 - needed:
        shown(f"waiting {61 - second:.0f} seconds for the next minute, so that every count falls in one window")
        time.sleep(61 - second)


class Client:
    """A confidential client of the tenant, which proves who it is with a
    secret."""

    def __init__(self, tenant, client_id, secret):
        self.tenant = tenant
        self.client_id = client_id
        self.secret = secret

    def basic(self, secret):
        pair = f"{urllib.parse.quote(self.client_id)}:{urllib.parse.quote(secret)}"
        return {"Authorization": "Basic " + base64.b64encode(pair.encode()).decode()}

    def token(self, secret, server=SERVER):
        return post_form(f"{server}/tenants/{self.tenant}/oauth2/token", {"grant_type": "client_credentials"},
                         self.basic(secret))

    def guess(self, server=SERVER):
        return self.token("a-guessed-secret", server)

    def push(self):
        verifier = encode(secrets.token_bytes(32))
        return post_form(f"{SERVER}/tenants/{self.tenant}/oauth2/par", {
            "response_type": "code", "client_id": self.client_id, "redirect_uri": REDIRECT_URI,
            "scope": "openid", "code_challenge": encode(sha256(verifier.encode())),
            "code_challenge_method": "S256",
        }, self.basic(self.secret))


def a_client(admin, application, name):
    made = admin.call("POST", f"/applications/{application}/clients", {
        "name": name, "type": "confidential", "grant_types": ["authorization_code", "client_credentials"],
        "redirect_uris": [REDIRECT_URI], "allowed_scopes": ["openid"],
    })
    return Client(admin.tenant, made["id"], made["client_secret"])


def limited(answer, bound, what):
    """Checks a refusal past a bound: 429, Retry-After and the RateLimit
    headers naming the bound, the endpoint's kind of error."""
    retry_after = answer.headers.get("Retry-After", "")
    check(answer.status == 429 and retry_after.isdigit() and 1 <= int(retry_after) <= 60,
          f"{what}: 429, with Retry-After {retry_after}"
          + ("" if answer.status == 429 else f" (answered {answer.status} {answer.text})"))
    check(answer.headers.get("RateLimit", "").startswith(f'"{bound}";r=0;'),
          f"RateLimit names the bound that refused it: {answer.headers.get('RateLimit')}")
    shown(f"RateLimit-Policy: {answer.headers.get('RateLimit-Policy')}")
    return int(retry_after)


# ---------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------

def two_tenants(tenant, other, suffix):
    step("Two tenants, their administrators, and a client in each that asks for tokens with a secret")
    for slug in (tenant, other):
        cli("tenant", "create", "--slug", slug, "--name", slug, "--open-registration")
        cli("keys", "rotate", "--tenant", slug)
    admin = bootstrap(tenant, f"admin-{suffix}@example.com")
    other_admin = bootstrap(other, f"admin-{suffix}@example.org")
    applications, clients = [], []
    for administrator in (admin, other_admin):
        application = administrator.call("POST", "/applications", {"name": "Billing", "first_party": True})["id"]
        applications.append(application)
        clients.append(a_client(administrator, application, "Billing service"))
    return admin, other_admin, applications[0], clients[0], clients[1]


def the_tenants_own_bounds(admin, other_admin):
    step("Each administrator sets the tenant's own bounds, below the installation's")
    read = request("GET", f"{SERVER}/tenants/{admin.tenant}/api/v1/administration/request-limits", None, admin.headers)
    in_force = {(item["endpoint"], item["bound"]): item for item in read.json()["in_force"]}
    token_client = in_force[("token", "client")]
    check(read.status == 200 and read.json()["limits"] == [] and token_client["per_minute"] == token_client["ceiling"],
          f"none set yet: the installation's ceiling is in force, {token_client['ceiling']} a minute per client")
    bounds = {"limits": [{"endpoint": "token", "bound": "client", "per_minute": 5},
                         {"endpoint": "pushed_request", "bound": "client", "per_minute": 3}]}
    unread = request("PUT", f"{SERVER}/tenants/{admin.tenant}/api/v1/administration/request-limits", bounds, admin.headers)
    check(unread.status == 428 and unread.code == "request.precondition_required",
          "replaced without the ETag of a read, it is refused: 428")
    changed = admin.replace("/request-limits", bounds)
    in_force = {(item["endpoint"], item["bound"]): item["per_minute"] for item in changed["in_force"]}
    check(in_force[("token", "client")] == 5 and in_force[("pushed_request", "client")] == 3,
          "with it, the token endpoint takes 5 requests a minute per client, the pushed request endpoint 3")
    changed = other_admin.replace("/request-limits", {"limits": [{"endpoint": "token", "bound": "client",
                                                                  "per_minute": 4}]})
    check([(item["endpoint"], item["bound"], item["per_minute"]) for item in changed["limits"]]
          == [("token", "client", 4)], f"{other_admin.tenant} takes 4 a minute per client, and nothing else of the first")


def a_client_that_guesses(client, other_client):
    step("A client that keeps guessing its secret")
    within_one_window()
    for left in range(4, -1, -1):
        answer = client.guess()
        check(answer.status == 401 and answer.json().get("error") == "invalid_client"
              and answer.headers.get("RateLimit", "").startswith(f'"client";r={left};'),
              f"a wrong secret: 401 invalid_client, RateLimit says {left} left")
    refused = client.guess()
    limited(refused, "client", "the sixth guess in the minute")
    check(refused.json().get("error") == "temporarily_unavailable" and "no-store" in refused.headers.get(
        "Cache-Control", ""), "its body is the token endpoint's kind of error, temporarily_unavailable")
    right = client.token(client.secret)
    check(right.status == 429, "even its right secret is refused until the window ends: nothing is looked at")
    # The same client identifier, guessing from the same address, at a
    # tenant whose own bound is 4: its counts start from nothing.
    same_name = Client(other_client.tenant, client.client_id, client.secret)
    answers = [same_name.guess().status for _ in range(3)]
    check(answers == [401, 401, 401],
          f"the same client identifier guessing at {other_client.tenant}, from the same address, is answered 401: "
          "the bounds of one tenant never count another's requests")


def the_refusal_in_the_audit_log(admin, client):
    step("The first refusal of the window is in the tenant's audit log")

    def found():
        items = admin.call("GET", "/audit-records?filter[action]=tenant.request_limit_reached")["items"]
        return items or None

    records = until("the record of the refusal", found)
    details = records[0]["details"]
    check(len(records) == 1 and details.get("endpoint") == "token" and details.get("bound") == "client"
          and details.get("client_id") == client.client_id,
          "tenant.request_limit_reached, once, naming the endpoint, the bound and the client")
    check("127.0.0.1" not in str(details), "the details never name the address the requests came from")


def two_servers_count_together(other_admin):
    step("Two servers of one installation count together")
    application = other_admin.call("GET", "/applications?search=Billing")["items"][0]["id"]
    other_client = a_client(other_admin, application, "Billing batch")
    subprocess.run(["docker", "rm", "-f", SECOND_SERVER_NAME], capture_output=True, check=False)
    started = subprocess.run(
        [*compose(), "run", "-d", "--no-deps", "--name", SECOND_SERVER_NAME,
         "-p", f"127.0.0.1:{SECOND_SERVER_PORT}:8080", "server"],
        capture_output=True, text=True, check=False,
    )
    if started.returncode != 0:
        raise Failed(f"the second server did not start:\n{started.stderr}")
    try:
        def answers():
            try:
                return request("GET", f"{SECOND_SERVER}/tenants/{other_admin.tenant}/.well-known/openid-configuration").status == 200
            except (Failed, OSError):  # not listening yet, or closing a connection it took while starting
                return False

        until("the second server", answers)
        check(True, f"a second server answers at {SECOND_SERVER}, on the stack's database")
        within_one_window()
        servers = [SERVER, SECOND_SERVER, SERVER, SECOND_SERVER]
        for number, server in enumerate(servers, start=1):
            answer = other_client.guess(server)
            check(answer.status == 401, f"guess {number}, at {server}: 401")
        for server in (SERVER, SECOND_SERVER):
            limited(other_client.guess(server), "client",
                    f"the fifth guess, at {server}, is past the bound of 4 the two servers counted together")
    finally:
        subprocess.run(["docker", "rm", "-f", SECOND_SERVER_NAME], capture_output=True, check=False)


def pushed_requests_past_a_bound(client):
    step("Pushed requests past the bound of a client")
    within_one_window()
    for number in range(1, 4):
        answer = client.push()
        check(answer.status == 201 and "request_uri" in answer.json(),
              f"pushed request {number}: 201, with a request_uri"
              + ("" if answer.status == 201 else f" (answered {answer.status} {answer.text})"))
    refused = client.push()
    limited(refused, "client", "the fourth in the minute")
    check(refused.json().get("error") == "temporarily_unavailable", "answered temporarily_unavailable")


def codes_by_email_past_a_bound(admin, ana):
    step("Codes by email asked for one address, again and again")
    said = cli("tenant", "email-sign-in", "--slug", admin.tenant, "--code", "on")
    check("email-sign-in code on" in said, f"{admin.tenant} lets people sign in with a code by email")
    before = set(message_ids(ana))
    base = f"/tenants/{admin.tenant}/interaction/sign-in"
    accepted = 0
    for _ in range(10):
        browser = Browser()
        browser.call("POST", base)
        asked = browser.call("POST", f"{base}/steps/email_code/send", {"email": ana})
        if asked.status != 202:
            break
        accepted += 1
    check(asked.status == 429 and asked.code == "authentication.too_many_attempts",
          f"after {accepted} codes, the next is refused: 429 authentication.too_many_attempts")
    shown("the tenant's lockout policy bounds asking, counted by the address asked about")
    until(f"the {accepted} messages", lambda: len(set(message_ids(ana)) - before) >= accepted or None)
    time.sleep(2)
    check(len(set(message_ids(ana)) - before) == accepted, f"{ana} received {accepted} messages, and no more")


def an_application_in_a_browser(admin, application, ana):
    step("An application running in a browser, on the origin its client lists")
    base = {"name": "Billing in the browser", "type": "public", "grant_types": ["authorization_code"],
            "redirect_uris": [REDIRECT_URI], "allowed_scopes": ["openid"]}
    for origin, why in (("https://*.acme.example", "a wildcard"), (f"{SPA}/app", "an origin with a path")):
        answer = request("POST", f"{SERVER}/tenants/{admin.tenant}/api/v1/administration/applications/{application}/clients",
                         {**base, "allowed_origins": [origin]}, admin.headers)
        check(answer.status == 422 and answer.code == "oauth.client_allowed_origin_invalid",
              f"{why}, {origin}, is refused when the client is saved")
    made = admin.call("POST", f"/applications/{application}/clients", {**base, "allowed_origins": [SPA]})
    check(made["allowed_origins"] == [SPA], f"the client lists {SPA}")
    client_id = made["id"]

    browser = signed_in(admin.tenant, ana)
    verifier = encode(secrets.token_bytes(32))
    parameters = {"response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT_URI,
                  "scope": "openid", "state": encode(secrets.token_bytes(12)),
                  "code_challenge": encode(sha256(verifier.encode())), "code_challenge_method": "S256"}
    answer = browser.call("GET", f"/tenants/{admin.tenant}/oauth2/authorize?" + urllib.parse.urlencode(parameters))
    back = query_of(answer.headers.get("Location", ""))
    check(answer.status in (302, 303) and back.get("state") == parameters["state"] and "code" in back,
          "Ana signed in: the page gets a code at its redirect address")

    token_endpoint = f"{SERVER}/tenants/{admin.tenant}/oauth2/token"
    userinfo = f"{SERVER}/tenants/{admin.tenant}/oauth2/userinfo"
    preflight = request("OPTIONS", token_endpoint, None,
                        {"Origin": SPA, "Access-Control-Request-Method": "POST",
                         "Access-Control-Request-Headers": "content-type"})
    check(preflight.status == 204 and preflight.headers.get("Access-Control-Allow-Origin") == SPA
          and "POST" in preflight.headers.get("Access-Control-Allow-Methods", ""),
          "the browser's preflight of the token endpoint is answered 204 for the origin, with POST")
    tokens = post_form(token_endpoint, {"grant_type": "authorization_code", "code": back["code"],
                                        "redirect_uri": REDIRECT_URI, "client_id": client_id,
                                        "code_verifier": verifier}, {"Origin": SPA})
    check(tokens.status == 200 and tokens.headers.get("Access-Control-Allow-Origin") == SPA,
          "the code is redeemed from the origin, and the answer names it in Access-Control-Allow-Origin")
    check(tokens.headers.get("Access-Control-Allow-Credentials") is None,
          "without Access-Control-Allow-Credentials: no cookie goes with a call from the page")
    shown(f"Access-Control-Expose-Headers: {tokens.headers.get('Access-Control-Expose-Headers')}")
    bearer = {"Authorization": f"Bearer {tokens.json()['access_token']}"}
    preflight = request("OPTIONS", userinfo, None, {"Origin": SPA, "Access-Control-Request-Method": "GET",
                                                    "Access-Control-Request-Headers": "authorization"})
    check(preflight.status == 204 and "Authorization" in preflight.headers.get("Access-Control-Allow-Headers", ""),
          "the preflight of UserInfo lets the page send Authorization")
    read = request("GET", userinfo, None, {**bearer, "Origin": SPA})
    check(read.status == 200 and read.headers.get("Access-Control-Allow-Origin") == SPA,
          "UserInfo answers the page, for the origin")

    step("The same calls from another origin")
    preflight = request("OPTIONS", userinfo, None, {"Origin": ELSEWHERE, "Access-Control-Request-Method": "GET"})
    check(preflight.headers.get("Access-Control-Allow-Origin") is None,
          f"a preflight from {ELSEWHERE} gets no cross-origin header: the browser sends nothing")
    read = request("GET", userinfo, None, {**bearer, "Origin": ELSEWHERE})
    check(read.headers.get("Access-Control-Allow-Origin") is None and "Origin" in read.headers.get("Vary", ""),
          "UserInfo called from it carries no cross-origin header, only Vary: Origin: the browser keeps the answer from the page")
    guessed = post_form(token_endpoint, {"grant_type": "authorization_code", "code": "not-a-code",
                                         "redirect_uri": REDIRECT_URI, "client_id": client_id,
                                         "code_verifier": verifier}, {"Origin": ELSEWHERE})
    check(guessed.headers.get("Access-Control-Allow-Origin") is None, "nor does the token endpoint")
    for path in ("/.well-known/openid-configuration", "/oauth2/jwks"):
        public = request("GET", f"{SERVER}/tenants/{admin.tenant}{path}", None, {"Origin": ELSEWHERE})
        check(public.status == 200 and public.headers.get("Access-Control-Allow-Origin") == "*",
              f"{path}, public, is readable from any origin")


def a_breached_password(admin, carla):
    step("A password found in a breach list")
    policy = admin.call("GET", "/breached-passwords")
    check(policy.get("reject") is True, f"{admin.tenant} refuses breached passwords, as every tenant does unless told")
    asked = request("POST", f"{SERVER}/tenants/{admin.tenant}/interaction/registration", {"email": carla})
    check(asked.status == 202, f"{carla} asks to register")
    _, token = link_from_message(carla, admin.tenant)
    refused = request("POST", f"{SERVER}/tenants/{admin.tenant}/interaction/registration/complete",
                      {"token": token, "password": BREACHED})
    check(refused.status == 422 and refused.code == "credential.password_breached",
          f"{BREACHED}, which the stack's list holds, is refused: credential.password_breached")
    browser, done = from_the_link(admin.tenant, "registration", token, PASSWORD)
    check(ended_signed_in(browser, done), "the link still works, and a password of her own is taken, signed in")
    check(completed(Browser().sign_in(admin.tenant, carla, PASSWORD)), f"{carla} signs in with it")


def main():
    sys.stdout.reconfigure(line_buffering=True)
    suffix = format(int(time.time() * 1000), "x")
    tenant, other = f"acme-{suffix}", f"globex-{suffix}"
    ana, carla = f"ana-{suffix}@example.com", f"carla-{suffix}@example.com"
    try:
        admin, other_admin, application, client, other_client = two_tenants(tenant, other, suffix)
        a_person(admin, ana, "Ana Lima")
        the_tenants_own_bounds(admin, other_admin)
        a_client_that_guesses(client, other_client)
        the_refusal_in_the_audit_log(admin, client)
        two_servers_count_together(other_admin)
        pushed_requests_past_a_bound(client)
        codes_by_email_past_a_bound(admin, ana)
        an_application_in_a_browser(admin, application, ana)
        a_breached_password(admin, carla)
    except Failed as failure:
        print(f"\nThe demonstration stopped: {failure}", file=sys.stderr)
        sys.exit(1)
    print("\nThe demonstration of Milestone 20 passed.")


if __name__ == "__main__":
    main()
