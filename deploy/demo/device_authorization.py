#!/usr/bin/env python3
"""The demonstration of the device authorization grant, Issue-195 of
Milestone 27.

Runs against the development stack and does what a television's client, a
person on her phone and another tenant's person would do. A public client
with the grant asks for codes and polls: `authorization_pending`, then
`slow_down`. Another client polling with the television's device code is
refused `invalid_grant`. Ana, signed in, types the code in small letters
without the hyphen, sees what it is for and allows it; the code is then
used. The television's next poll answers the tokens, and the one after is
refused. A second request, denied, is `access_denied`. Bruno, in another
tenant, finds nothing behind Ana's code, and guessing codes there is
limited per address by that tenant's own bound. Every answer is checked;
the first one that is not what it should be stops the demonstration with a
non-zero exit status.

    docker compose -f deploy/docker/compose.yaml up --build --wait
    python3 deploy/demo/device_authorization.py

It needs Python 3 and Docker, and nothing outside the standard library. The
television is played by the script. A request that expires is answered
`expired_token`; it lives ten minutes, too long for the demonstration, so
the server's tests show it. See docs/operations/quick-start.md.
"""

import json
import secrets
import sys
import time

from backchannel_authentication import bootstrap, claims_of
from demo import SERVER, Failed, check, cli, request, shown, step
from external_identities import post_form
from requests_and_claims import Key, basic
from what_was_left_out import a_person, signed_in

DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code"
ALPHABET = set("BCDFGHJKLMNPQRSTVWXZ")


class Television:
    """A public client of the tenant: it names itself with its identifier."""

    def __init__(self, tenant, client_id):
        self.tenant = tenant
        self.client_id = client_id

    def post(self, endpoint, fields):
        return post_form(f"{SERVER}/tenants/{self.tenant}/oauth2/{endpoint}", {"client_id": self.client_id, **fields})

    def ask(self):
        return self.post("device-authorization", {"scope": "openid offline_access"})

    def poll(self, device_code):
        return self.post("token", {"grant_type": DEVICE_CODE, "device_code": device_code})


def error_of(answer):
    return answer.json().get("error") if answer.text else None


def a_client(admin, application, name, grants):
    made = admin.call("POST", f"/applications/{application}/clients", {
        "name": name, "type": "public", "grant_types": grants,
        "allowed_scopes": ["openid", "offline_access"],
    })
    return Television(admin.tenant, made["id"])


def is_user_code(code):
    groups = code.split("-")
    return len(groups) == 2 and all(len(group) == 4 and set(group) <= ALPHABET for group in groups)


def asked(television, what):
    answer = television.ask()
    check(answer.status == 200 and is_user_code(answer.json().get("user_code", "")),
          what + ("" if answer.status == 200 else f" (answered {answer.status} {answer.text})"))
    return answer.json()


# ---------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------

def two_tenants_and_their_people(tenant, other, suffix, ana, bruno):
    step("Two tenants, their administrators, Ana and Bruno")
    for slug in (tenant, other):
        cli("tenant", "create", "--slug", slug, "--name", slug)
        cli("keys", "rotate", "--tenant", slug)
    admin, _ = bootstrap(tenant, f"admin-{suffix}@example.com")
    other_admin, _ = bootstrap(other, f"admin-{suffix}@example.org")
    ana_id = a_person(admin, ana, "Ana Lima")
    a_person(other_admin, bruno, "Bruno Costa")
    shown(f"{ana} in {tenant}, {bruno} in {other}")
    return admin, other_admin, ana_id


def discovery_names_it(tenant):
    step("Discovery names the endpoint and the grant")
    issuer = request("GET", f"{SERVER}/tenants/{tenant}/.well-known/openid-configuration").json()
    check(issuer.get("device_authorization_endpoint") == f"{issuer['issuer']}/oauth2/device-authorization",
          "device_authorization_endpoint is the tenant's own")
    check(DEVICE_CODE in issuer["grant_types_supported"], f"{DEVICE_CODE} is among the grants")


def a_television_asks_and_polls(admin, application):
    step("A television's client asks for a code, and polls")
    television = a_client(admin, application, "Living-room television", [DEVICE_CODE, "refresh_token"])
    codes = asked(television, "the television is given a device code and a user code of two groups of four letters")
    check(codes["verification_uri"].endswith(f"/tenants/{admin.tenant}/account/device")
          and codes["verification_uri_complete"] == f"{codes['verification_uri']}?user_code={codes['user_code']}"
          and codes["interval"] == 5 and codes["expires_in"] == 600,
          "with the device page, the page with the code filled in, an interval of 5 seconds and ten minutes to live")
    shown(f"user_code {codes['user_code']} at {codes['verification_uri']}")
    pending = television.poll(codes["device_code"])
    check(pending.status == 400 and error_of(pending) == "authorization_pending",
          "its first poll is answered authorization_pending")
    too_soon = television.poll(codes["device_code"])
    check(too_soon.status == 400 and error_of(too_soon) == "slow_down",
          "a poll before the interval passed is answered slow_down")
    web = admin.call("POST", f"/applications/{application}/clients", {
        "name": "Films on the web", "type": "public", "grant_types": ["authorization_code"],
        "redirect_uris": ["https://films.example.com/callback"], "allowed_scopes": ["openid"],
    })
    refused = Television(admin.tenant, web["id"]).ask()
    check(refused.status == 400 and error_of(refused) == "unauthorized_client",
          "a client without the grant is refused: unauthorized_client")
    return television, codes


def another_client_polls(admin, application, codes):
    step("Another client's poll with the code")
    console = a_client(admin, application, "Games console", [DEVICE_CODE])
    refused = console.poll(codes["device_code"])
    check(refused.status == 400 and error_of(refused) == "invalid_grant",
          "a second client polling with the television's device code is refused: invalid_grant")
    return console


def ana_types_the_code(tenant, ana, other, bruno, codes):
    step("Ana types the code on her phone")
    browser = signed_in(tenant, ana)
    browser.call("GET", f"/tenants/{tenant}/interaction/session")
    typed = codes["user_code"].lower().replace("-", "")
    waiting = browser.call("POST", f"/tenants/{tenant}/interaction/device", {"user_code": typed})
    body = waiting.json()
    check(waiting.status == 200 and body.get("user_code") == codes["user_code"]
          and body.get("application") == "Films" and body.get("offline_access") is True
          and [scope["scope"] for scope in body.get("scopes", [])] == ["openid"],
          "typed in small letters without the hyphen, it names the application, its scopes and offline access")
    elsewhere = signed_in(other, bruno)
    elsewhere.call("GET", f"/tenants/{other}/interaction/session")
    unknown = elsewhere.call("POST", f"/tenants/{other}/interaction/device", {"user_code": codes["user_code"]})
    check(unknown.status == 404 and unknown.code == "oauth.user_code_unknown",
          f"Bruno, typing the same code in {other}, finds nothing: oauth.user_code_unknown")
    return browser, typed


def she_allows(tenant, browser, typed):
    step("She allows, and the code is used")
    approved = browser.call("POST", f"/tenants/{tenant}/interaction/device/answer", {"user_code": typed, "decision": "allow"})
    check(approved.status == 200 and approved.json() == {"status": "approved"}, "her answer approves the request")
    again = browser.call("POST", f"/tenants/{tenant}/interaction/device", {"user_code": typed})
    check(again.status == 404 and again.code == "oauth.user_code_unknown",
          "the same code typed again is oauth.user_code_unknown")


def the_television_gets_its_tokens(television, console, codes, ana_id):
    step("The television gets its tokens, once")
    # The slow_down made the request's interval 5 seconds longer.
    time.sleep(10.5)
    answer = television.poll(codes["device_code"])
    check(answer.status == 200 and {"access_token", "id_token", "refresh_token"} <= answer.json().keys(),
          "the next poll answers an access token, a refresh token and an ID token"
          + ("" if answer.status == 200 else f" (answered {answer.status} {answer.text})"))
    check(claims_of(answer.json()["id_token"]).get("sub") == ana_id, "whose subject is Ana")
    refused = console.poll(codes["device_code"])
    check(refused.status == 400 and error_of(refused) == "invalid_grant",
          "the other client's poll is still invalid_grant")
    time.sleep(10.5)
    again = television.poll(codes["device_code"])
    check(again.status == 400 and error_of(again) == "invalid_grant", "the poll after it is refused: invalid_grant")


def a_request_denied(tenant, television, browser):
    step("A request denied")
    codes = asked(television, "the television asks again")
    denied = browser.call("POST", f"/tenants/{tenant}/interaction/device/answer",
                          {"user_code": codes["user_code"], "decision": "deny"})
    check(denied.status == 200 and denied.json() == {"status": "denied"}, "Ana denies it on her phone")
    answer = television.poll(codes["device_code"])
    check(answer.status == 400 and error_of(answer) == "access_denied", "the next poll is access_denied")


def guessing_is_limited(other_admin, other, bruno):
    step("Guessing is limited per address")
    changed = other_admin.replace("/request-limits", {"limits": [
        {"endpoint": "device_verification", "bound": "address", "per_minute": 5},
    ]})
    in_force = {(item["endpoint"], item["bound"]): item["per_minute"] for item in changed["in_force"]}
    check(in_force[("device_verification", "address")] == 5,
          f"{other} takes 5 codes a minute from an address on the device page")
    browser = signed_in(other, bruno)
    browser.call("GET", f"/tenants/{other}/interaction/session")
    in_a_window_of_its_own()
    for guess in range(5):
        code = "".join(secrets.choice(sorted(ALPHABET)) for _ in range(8))
        answer = browser.call("POST", f"/tenants/{other}/interaction/device", {"user_code": code})
        check(answer.status == 404 and answer.code == "oauth.user_code_unknown",
              f"guess {guess + 1} is oauth.user_code_unknown")
    sixth = browser.call("POST", f"/tenants/{other}/interaction/device", {"user_code": "BCDF-GHJK"})
    check(sixth.status == 429 and sixth.code == "request.too_many_requests" and sixth.headers.get("Retry-After"),
          f"the sixth is answered 429, to try again in {sixth.headers.get('Retry-After')} seconds")


def in_a_window_of_its_own():
    """Waits for the next minute: Bruno's look-up of Ana's code, earlier,
    counted at the same address in his tenant, and the guesses must start
    from none."""
    second = time.time() % 60
    shown(f"waiting {61 - second:.0f} seconds for the next minute, so that the guesses start from none")
    time.sleep(61 - second)


def assertions_and_details(admin, ana_id, browser):
    """The two other grants and requests of Milestone 27."""
    step("A confidential client exchanges a partner assertion exactly once")
    discovery = request("GET", f"{SERVER}/tenants/{admin.tenant}/.well-known/openid-configuration").json()
    issuer = discovery["issuer"]
    grant = "urn:ietf:params:oauth:grant-type:jwt-bearer"
    check(grant in discovery["grant_types_supported"], "the tenant advertises the assertion grant")
    audience = "https://invoices.example.com"
    app = admin.call("POST", "/applications", {"name": "Invoices", "first_party": True})["id"]
    resource = admin.call("POST", "/resource-servers", {
        "application_id": app, "name": "Invoice service", "audience": audience,
        "scopes": [{"name": "invoices:read", "description": "Read invoices"}],
    })
    partner = admin.call("POST", "/applications", {"name": "Partner", "first_party": False})["id"]
    client = admin.call("POST", f"/applications/{partner}/clients", {
        "name": "Partner service", "type": "confidential",
        "grant_types": [grant], "allowed_scopes": ["invoices:read"],
    })
    key = Key("partner-1")
    source = "https://partner.example.com"
    admin.call("POST", "/assertion-issuers", {
        "issuer": source, "name": "Partner service", "keys": [key.jwk],
        "algorithms": ["ES256"], "client_ids": [client["id"]], "scopes": ["invoices:read"],
        "subject_rule": {"kind": "user_id"},
    })
    now = int(time.time())
    assertion = key.signed({"iss": source, "aud": issuer, "sub": ana_id, "iat": now,
                            "exp": now + 60, "jti": secrets.token_urlsafe(20)})
    auth = {"Authorization": basic(client["id"], client["client_secret"])}
    fields = {"grant_type": grant, "assertion": assertion}
    token_url = f"{SERVER}/tenants/{admin.tenant}/oauth2/token"
    answer = post_form(token_url, fields, auth)
    check(answer.status == 200 and answer.json().get("scope") == "invoices:read",
          "the registered partner can request its one scope")
    check(claims_of(answer.json()["access_token"])["sub"] == ana_id
          and not {"id_token", "refresh_token"}.intersection(answer.json()), "only Ana's access token is issued")
    repeated = post_form(token_url, fields, auth)
    check(repeated.status == 400 and error_of(repeated) == "invalid_grant", "the assertion cannot be replayed")

    step("A device asks to read exactly one invoice")
    kind = "invoice_read"
    admin.call("POST", f"/resource-servers/{resource['id']}/authorization-details-types", {
        "type": kind, "display": {"en": {"name": "Invoice", "summary": "Read invoice {/invoice}"}},
        "schema": {"type": "object", "required": ["invoice"], "additionalProperties": False,
                   "properties": {"invoice": {"type": "string", "minLength": 1, "maxLength": 16}}},
    })
    made = admin.call("POST", f"/applications/{partner}/clients", {
        "name": "Invoice reader", "type": "public", "grant_types": [DEVICE_CODE],
        "allowed_scopes": ["invoices:read"], "authorization_details_types": [kind],
    })
    reader = Television(admin.tenant, made["id"])
    request_fields = {"resource": audience, "scope": "invoices:read"}
    invalid = reader.post("device-authorization", {**request_fields, "authorization_details": json.dumps([
        {"type": kind, "invoice": 42}])})
    check(invalid.status == 400 and error_of(invalid) == "invalid_authorization_details",
          "an invoice number of the wrong type is refused before approval")
    details = [{"type": kind, "invoice": "42"}]
    issued = reader.post("device-authorization", {**request_fields, "authorization_details": json.dumps(details)})
    check(issued.status == 200, "an invoice matching the registered schema is accepted")
    codes = issued.json()
    path = f"/tenants/{admin.tenant}/interaction/device"
    shown_request = browser.call("POST", path, {"user_code": codes["user_code"]})
    shown_details = shown_request.json().get("authorization_details", [])
    check(len(shown_details) == 1 and shown_details[0]["type"] == kind
          and {"pointer": "/invoice", "value": "42"} in shown_details[0]["members"],
          "the person sees the exact invoice before approval")
    approval = browser.call("POST", path + "/answer", {"user_code": codes["user_code"], "decision": "allow"})
    check(approval.status == 200, "the person approves that invoice")
    token = reader.poll(codes["device_code"])
    check(token.status == 200 and token.json().get("authorization_details") == details
          and claims_of(token.json()["access_token"]).get("authorization_details") == details,
          "the response and access token carry the approved detail")


def main():
    sys.stdout.reconfigure(line_buffering=True)
    suffix = format(int(time.time() * 1000), "x")
    tenant, other = f"acme-{suffix}", f"globex-{suffix}"
    ana, bruno = f"ana-{suffix}@example.com", f"bruno-{suffix}@example.org"
    try:
        admin, other_admin, ana_id = two_tenants_and_their_people(tenant, other, suffix, ana, bruno)
        discovery_names_it(tenant)
        application = admin.call("POST", "/applications", {"name": "Films", "first_party": True})["id"]
        television, codes = a_television_asks_and_polls(admin, application)
        console = another_client_polls(admin, application, codes)
        browser, typed = ana_types_the_code(tenant, ana, other, bruno, codes)
        she_allows(tenant, browser, typed)
        the_television_gets_its_tokens(television, console, codes, ana_id)
        assertions_and_details(admin, ana_id, browser)
        a_request_denied(tenant, television, browser)
        guessing_is_limited(other_admin, other, bruno)
    except Failed as failure:
        print(f"\nThe demonstration stopped: {failure}", file=sys.stderr)
        sys.exit(1)
    print("\nThe demonstration of the device authorization grant passed.")


if __name__ == "__main__":
    main()
