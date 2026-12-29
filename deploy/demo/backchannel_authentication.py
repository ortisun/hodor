#!/usr/bin/env python3
"""The demonstration of Milestone 19: client-initiated backchannel
authentication.

Runs against the development stack and does what an administrator, a call
centre's clients, a person and the tenant's authentication device service
would do. The administrator turns backchannel authentication on. A terminal
client asks for Ana by her email address with a binding message and polls:
`authorization_pending`. On her account page Ana reads the binding message,
approves once her authenticator application has raised her sign-in to the
tenant's level, and the next poll answers the tokens and the one after is
refused. A ping client is told at its notification address, with its own
bearer token, once the device service approved. A webhook tells the device
service of a request, and its answer through the administration interface
gives the client its tokens. A person of another tenant is
`unknown_user_id`; a request left to expire is `expired_token`. Then a
client held to FAPI-CIBA: refused while it breaks a rule of the profile,
its requests refused unless signed and written for an hour at most, and its
poll refused without the certificate its tokens would be bound to. Every
answer is checked; the first one that is not what it should be stops the
demonstration with a non-zero exit status.

    docker compose -f deploy/docker/compose.yaml up --build --wait
    python3 deploy/demo/backchannel_authentication.py

It needs Python 3 and Docker, and nothing outside the standard library. The
clients are played by the script; the ping client's notification address
is a path of the stack's receiver of webhooks, which keeps what the worker
sends it. Ana approves with an authenticator application rather than a
passkey: the script plays both factors as Milestone 4's demonstration does.
The stack forwards no client certificate, so the tokens of the FAPI-CIBA
client are not issued here; the server's tests bind them, and the OpenID
conformance suite's FAPI-CIBA plan runs where the stack has its address for
mutual TLS. See docs/operations/quick-start.md.
"""

import base64
import json
import secrets
import sys
import time

from authorization import Administrator, application as resource_application
from spiffe import WorkloadIssuer
from demo import SERVER, Failed, check, cli, request, shown, step, until
from external_identities import post_form
from requests_and_claims import ASSERTION_TYPE, Key
from strong_authentication import an_authenticator_application, encode
from what_was_left_out import RECEIVER, RECEIVER_INSIDE, a_person, received, signed_in

CIBA = "urn:openid:params:grant-type:ciba"
BINDING_MESSAGE = "Card 4711 blocked"


def bootstrap(tenant, operator):
    """The tenant's first administrator, and the administrator's identifier."""
    said = dict(line.split(" ", 1) for line in
                cli("admin", "bootstrap", "--tenant", tenant, "--email", operator).splitlines())
    check(said.get("role") == "tenant_administrator", f"{operator} is an administrator of {tenant}")
    return Administrator(tenant, said["token"]), said["user"].split(" ")[0]


class Desk:
    """A client of the call centre that proves who it is with a secret."""

    def __init__(self, tenant, name, client_id, secret):
        self.tenant = tenant
        self.name = name
        self.client_id = client_id
        self.secret = secret

    def post(self, endpoint, fields):
        basic = base64.b64encode(f"{self.client_id}:{self.secret}".encode()).decode()
        return post_form(f"{SERVER}/tenants/{self.tenant}/oauth2/{endpoint}", fields,
                         {"Authorization": f"Basic {basic}"})

    def ask(self, hint, **extra):
        return self.post("bc-authorize", {"scope": "openid offline_access", "login_hint": hint, **extra})

    def poll(self, auth_req_id):
        return self.post("token", {"grant_type": CIBA, "auth_req_id": auth_req_id})


def error_of(answer):
    return answer.json().get("error") if answer.text else None


def asked(answer, who):
    check(answer.status == 200 and "auth_req_id" in answer.json(),
          f"{who} is given an auth_req_id" + ("" if answer.status == 200 else f" (answered {answer.status} {answer.text})"))
    shown(f"expires_in {answer.json()['expires_in']}, interval {answer.json()['interval']}")
    return answer.json()["auth_req_id"]


def tokens_after_the_interval(desk, auth_req_id, what, interval=5):
    """Waits out the request's interval, then polls: the tokens."""
    time.sleep(interval + 0.5)
    answer = desk.poll(auth_req_id)
    check(answer.status == 200 and {"access_token", "id_token", "refresh_token"} <= answer.json().keys(),
          what + ("" if answer.status == 200 else f" (answered {answer.status} {answer.text})"))
    return answer.json()


def claims_of(token):
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


# ---------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------

def two_tenants_and_their_people(tenant, other, suffix, ana, bruno):
    step("Two tenants, their administrators, Ana and Bruno")
    for slug in (tenant, other):
        cli("tenant", "create", "--slug", slug, "--name", slug)
        cli("keys", "rotate", "--tenant", slug)
    admin, owner = bootstrap(tenant, f"admin-{suffix}@example.com")
    other_admin, _ = bootstrap(other, f"admin-{suffix}@example.org")
    ana_id = a_person(admin, ana, "Ana Lima")
    a_person(other_admin, bruno, "Bruno Costa")
    shown(f"{ana} in {tenant}, {bruno} in {other}")
    return admin, owner, ana_id


def the_administrator_turns_it_on(admin):
    step("The administrator turns backchannel authentication on")
    issuer = request("GET", f"{SERVER}/tenants/{admin.tenant}/.well-known/openid-configuration").json()
    check("backchannel_authentication_endpoint" not in issuer and CIBA not in issuer["grant_types_supported"],
          "while it is off, discovery names neither the endpoint nor the grant")
    policy = admin.call("PUT", "/backchannel-authentication", {
        "enabled": True, "lifetime_seconds": 120, "interval_seconds": 5,
        "approval_assurance": "multi_factor", "device_service_assurance": "multi_factor",
    })
    check(policy["enabled"] and policy["approval_assurance"] == "multi_factor",
          "the policy is on: an approval must reach multi-factor")
    issuer = request("GET", f"{SERVER}/tenants/{admin.tenant}/.well-known/openid-configuration").json()
    check(issuer.get("backchannel_authentication_endpoint", "").endswith("/oauth2/bc-authorize")
          and CIBA in issuer["grant_types_supported"]
          and issuer["backchannel_token_delivery_modes_supported"] == ["poll", "ping", "push"],
          "discovery names the endpoint, the grant and the three modes")
    return issuer["issuer"]


def a_client(admin, application, name, **settings):
    made = admin.call("POST", f"/applications/{application}/clients", {
        "name": name, "type": "confidential", "grant_types": [CIBA, "refresh_token"],
        "allowed_scopes": ["openid", "offline_access"], **settings,
    })
    return made


def a_terminal_client_polls(admin, application, ana):
    step("A terminal client asks for Ana by her address, with a binding message, and polls")
    made = a_client(admin, application, "Call centre terminal")
    check(made["backchannel_token_delivery_mode"] == "poll", "the client polls, the mode unless another is given")
    desk = Desk(admin.tenant, "the terminal", made["id"], made["client_secret"])
    auth_req_id = asked(desk.ask(ana, binding_message=BINDING_MESSAGE), "the terminal")
    pending = desk.poll(auth_req_id)
    check(pending.status == 400 and error_of(pending) == "authorization_pending",
          "its first poll is answered authorization_pending")
    too_soon = desk.poll(auth_req_id)
    check(too_soon.status == 400 and error_of(too_soon) == "slow_down",
          "a poll before the interval passed is answered slow_down")
    return desk, auth_req_id


def ana_approves_on_her_account_page(tenant, ana, desk, auth_req_id):
    step("Ana reads the binding message on her account page and approves")
    browser = signed_in(tenant, ana)
    # The account page reads the session first, and with it the token
    # every change it sends carries.
    browser.call("GET", f"/tenants/{tenant}/interaction/session")
    authenticator, _ = an_authenticator_application(browser, tenant)
    listed = browser.call("GET", f"/tenants/{tenant}/interaction/backchannel-requests").json()["requests"]
    check(len(listed) == 1 and listed[0]["binding_message"] == BINDING_MESSAGE
          and listed[0]["application"] == "Call centre",
          "her account page shows the request, with the application and the binding message")
    answer = f"/tenants/{tenant}/interaction/backchannel-requests/{listed[0]['id']}"
    stepped = browser.call("POST", answer, {"decision": "allow"}).json()
    check(stepped.get("status") == "step_up",
          "a password is not the tenant's level: the page asks her to sign in again")
    waiting = browser.call("GET", f"/tenants/{tenant}/interaction/sign-in").json()
    check(waiting.get("step") == "totp", "the sign-in asks only for the code of her authenticator application")
    done = browser.call("POST", f"/tenants/{tenant}/interaction/sign-in/steps/totp", {"code": authenticator.code()})
    check(done.status == 200 and done.json().get("status") == "completed", "the code raises her sign-in")
    browser.call("GET", f"/tenants/{tenant}/interaction/session")
    approved = browser.call("POST", answer, {"decision": "allow"})
    check(approved.status == 200 and approved.json() == {"status": "approved"}, "now she approves")
    # The slow_down made the request's interval 5 seconds longer.
    tokens = tokens_after_the_interval(desk, auth_req_id, "the next poll answers the tokens", interval=10)
    identity = claims_of(tokens["id_token"])
    check(identity.get("acr") == "urn:hodor:acr:mfa" and "otp" in identity.get("amr", []),
          "the ID token says how she approved: multi-factor, with a code")
    shown(f"amr {identity['amr']}")
    again = desk.poll(auth_req_id)
    check(again.status == 400 and error_of(again) == "invalid_grant", "the poll after it is refused: invalid_grant")


def a_device_service(admin, owner):
    step("The tenant's authentication device service: a service account and its SPIFFE client")
    account = admin.call("POST", "/service-accounts", {"name": "Telephone application", "owners": [owner]})
    cli("admin", "grant", "--tenant", admin.tenant, "--user", account["id"], "--role",
        "authentication_device_service")
    audience = "urn:hodor:administration"
    scope = "backchannel-authentication:answer"
    app, _ = resource_application(admin, "Administration", audience, [scope])
    issuer = WorkloadIssuer(admin)
    client = admin.call("POST", f"/applications/{app}/clients", {
        "name": "Telephone application", "type": "confidential",
        "grant_types": ["client_credentials"], "allowed_scopes": [scope],
        "principal": account["id"], "spiffe_id": "spiffe://demo.test/services/phone",
    })
    answer = issuer.token(client, resource=audience, scope=scope)
    check(answer.status == 200, "the device service gets an administration token for one scope")
    return Administrator(admin.tenant, answer.json()["access_token"])


def waiting_for(device, person):
    return device.call("GET", f"/users/{person}/backchannel-authentication-requests")["items"]


def the_device_service_approves(device, person, client_id):
    request_id = until("the request in the device service's list", lambda: next(
        (item["id"] for item in waiting_for(device, person) if item["client_id"] == client_id), None))
    approved = device.call("POST", f"/backchannel-authentication-requests/{request_id}:approve",
                           {"user_id": person, "assurance": "multi_factor"})
    check(approved["status"] == "approved", "the device service approves for her, vouching for multi-factor")
    return request_id


def a_ping_client_is_told(admin, application, device, ana, ana_id, suffix):
    step("A ping client is told at its notification address")
    path = f"/ciba/{suffix}/ping"
    made = a_client(admin, application, "Call centre ping desk", backchannel_token_delivery_mode="ping",
                    backchannel_client_notification_endpoint=f"{RECEIVER_INSIDE}{path}")
    desk = Desk(admin.tenant, "the ping desk", made["id"], made["client_secret"])
    token = f"ping-{suffix}"
    auth_req_id = asked(desk.ask(ana, client_notification_token=token), "the ping desk")
    the_device_service_approves(device, ana_id, made["id"])
    ping = until("the worker's ping", lambda: received(path))[0]
    check(ping["headers"]["authorization"] == f"Bearer {token}",
          "the worker called the notification address with the client's own bearer token")
    check(json.loads(ping["body"]) == {"auth_req_id": auth_req_id}, "and the request's auth_req_id, nothing more")
    tokens_after_the_interval(desk, auth_req_id, "the ping desk polls and gets the tokens")


def a_webhook_tells_the_device_service(admin, application, device, desk, ana, ana_id, suffix):
    step("A webhook tells the device service of a request, and its answer gives the client its tokens")
    path = f"/ciba/{suffix}/requested"
    said = cli("webhook", "add", "--tenant", admin.tenant, "--url", f"{RECEIVER_INSIDE}{path}",
               "--event", "oauth.backchannel_authentication_requested",
               "--description", "The tenant's authentication device service")
    check(said.splitlines()[0].startswith("created "), "the device service subscribes to the request event")
    auth_req_id = asked(desk.ask(ana), "the terminal")
    delivery = until("the webhook of the request", lambda: received(path))[0]
    event = json.loads(delivery["body"])
    check(event.get("type") == "oauth.backchannel_authentication_requested", "the webhook arrived")
    check(ana not in delivery["body"] and auth_req_id not in delivery["body"],
          "it names neither the hint nor the auth_req_id")
    request_id = the_device_service_approves(device, ana_id, desk.client_id)
    check(request_id in delivery["body"], "it named the request the device service answered")
    tokens_after_the_interval(desk, auth_req_id, "the terminal polls and gets the tokens")


def what_is_refused(desk, ana, bruno, other):
    step("A person of another tenant, and a request left to expire")
    unknown = desk.ask(bruno)
    check(unknown.status == 400 and error_of(unknown) == "unknown_user_id",
          f"{bruno}, a person of {other}, is unknown_user_id here")
    other_desk = Desk(other, "the terminal at the other tenant", desk.client_id, desk.secret)
    elsewhere = other_desk.ask(bruno)
    # The other tenant never turned backchannel authentication on, so its
    # endpoint is not there at all; the client would be nobody there anyway.
    check(elsewhere.status == 404 and elsewhere.json().get("code") == "route.not_found",
          f"{other} has not turned it on: its endpoint is not there, for this client or any")
    auth_req_id = asked(desk.ask(ana, requested_expiry="5"), "a request of five seconds")
    time.sleep(6)
    expired = desk.poll(auth_req_id)
    check(expired.status == 400 and error_of(expired) == "expired_token", "polled after it expired: expired_token")


def fapi_ciba(admin, application, device, issuer, ana, ana_id, suffix):
    step("A client held to FAPI-CIBA")
    held = {
        "authentication_method": "private_key_jwt",
        "backchannel_authentication_request_signing_alg": "ES256",
        "tls_client_certificate_bound_access_tokens": True,
        "id_token_signed_response_alg": "PS256",
        "security_profile": "fapi_ciba",
    }
    for name, broken in (("a secret", {"authentication_method": "client_secret_basic"}),
                         ("requests that need not be signed",
                          {"backchannel_authentication_request_signing_alg": None}),
                         ("tokens bound to nothing", {"tls_client_certificate_bound_access_tokens": False})):
        answer = request("POST", f"{SERVER}/tenants/{admin.tenant}/api/v1/administration/applications/{application}/clients",
                         {"name": "Bank desk", "type": "confidential", "grant_types": [CIBA, "refresh_token"],
                          "allowed_scopes": ["openid"], **held, **broken}, admin.headers)
        check(answer.status == 422 and answer.code == "oauth.client_security_profile_unkept",
              f"with {name}, it is refused for the rule it breaks")
        shown(answer.json().get("detail", ""))
    made = a_client(admin, application, "Bank desk", **held)
    key = Key(f"bank-{suffix}")
    admin.call("POST", f"/clients/{made['id']}/keys", {"jwk": key.jwk})
    check(made["security_profile"] == "fapi_ciba", "kept, it is made, with a key the administrator registered")

    def assertion():
        now = int(time.time())
        return key.signed({"iss": made["id"], "sub": made["id"], "aud": issuer, "iat": now, "exp": now + 60,
                           "jti": encode(secrets.token_bytes(16))})

    def post(endpoint, fields):
        return post_form(f"{SERVER}/tenants/{admin.tenant}/oauth2/{endpoint}", {
            **fields, "client_id": made["id"], "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": assertion()})

    def signed(**changed):
        now = int(time.time())
        return key.signed({"iss": made["id"], "aud": issuer, "iat": now, "nbf": now, "exp": now + 300,
                           "jti": encode(secrets.token_bytes(16)), "scope": "openid", "login_hint": ana,
                           "binding_message": "Transfer 4711", **changed})

    unsigned = post("bc-authorize", {"scope": "openid", "login_hint": ana})
    check(unsigned.status == 400 and error_of(unsigned) == "invalid_request", "a request that is not signed is refused")
    too_long = post("bc-authorize", {"request": signed(exp=int(time.time()) + 70 * 60)})
    check(too_long.status == 400 and error_of(too_long) == "invalid_request",
          "a signed request written for seventy minutes is refused")
    shown(too_long.json().get("error_description", ""))
    auth_req_id = asked(post("bc-authorize", {"request": signed()}), "a request signed as the profile asks")
    the_device_service_approves(device, ana_id, made["id"])
    time.sleep(5.5)
    unbound = post("token", {"grant_type": CIBA, "auth_req_id": auth_req_id})
    check(unbound.status == 400 and error_of(unbound) == "invalid_request",
          "its poll without a client certificate is refused: its tokens are bound to one")
    shown("this stack forwards no certificate; the conformance stack's address for mutual TLS does")


def main():
    sys.stdout.reconfigure(line_buffering=True)
    suffix = format(int(time.time() * 1000), "x")
    tenant, other = f"acme-{suffix}", f"globex-{suffix}"
    ana, bruno = f"ana-{suffix}@example.com", f"bruno-{suffix}@example.org"
    try:
        check(request("GET", f"{RECEIVER}/health").status == 200, f"the stack's receiver answers at {RECEIVER}")
        admin, owner, ana_id = two_tenants_and_their_people(tenant, other, suffix, ana, bruno)
        issuer = the_administrator_turns_it_on(admin)
        application = admin.call("POST", "/applications", {"name": "Call centre", "first_party": True})["id"]
        desk, auth_req_id = a_terminal_client_polls(admin, application, ana)
        ana_approves_on_her_account_page(tenant, ana, desk, auth_req_id)
        device = a_device_service(admin, owner)
        a_ping_client_is_told(admin, application, device, ana, ana_id, suffix)
        a_webhook_tells_the_device_service(admin, application, device, desk, ana, ana_id, suffix)
        what_is_refused(desk, ana, bruno, other)
        fapi_ciba(admin, application, device, issuer, ana, ana_id, suffix)
    except Failed as failure:
        print(f"\nThe demonstration stopped: {failure}", file=sys.stderr)
        sys.exit(1)
    print("\nThe demonstration of Milestone 19 passed.")


if __name__ == "__main__":
    main()
