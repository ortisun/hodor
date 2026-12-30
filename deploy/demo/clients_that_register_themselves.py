#!/usr/bin/env python3
"""The demonstration of Milestone 15: clients that register themselves.

Runs against the development stack and does what an administrator and four
applications would do: the registration endpoint of a tenant that has not
turned it on is no address at all; the administrator turns it on and makes
an initial access token good for one registration; an application registers
with it, reads its registration back, changes its name and removes itself,
and the same token is refused for a second registration; an application
registers with a software statement of an issuer the tenant trusts, and
another with one of an issuer it does not; an application whose keys are at
its own address proves who it is with them, rotates its key there, and its
next assertion is accepted; an application that asks for
`client_credentials` is refused by the policy; and nothing of one tenant's
registrations is anything at another. Every answer is checked; the first
one that is not what it should be stops the demonstration with a non-zero
exit status.

    docker compose -f deploy/docker/compose.yaml up --build --wait
    python3 deploy/demo/clients_that_register_themselves.py

It needs Python 3 and Docker, and nothing outside the standard library. The
applications are played by the script: they register redirect addresses
nobody listens on, and sign with P-256 keys made here, as in the
demonstration of Milestone 13. The address where one keeps its key set is a
path of the stack's receiver of webhooks, which answers what the script puts
there. The Dynamic and 3rd Party-Init plans of the OpenID conformance suite
run in continuous integration against the image (docs/operations/
conformance.md). See docs/operations/quick-start.md.
"""

import io
import json
import secrets
import sys
import time

from demo import SERVER, Failed, check, cli, request, shown, step, until
from external_identities import post_form
from requests_and_claims import ASSERTION_TYPE, Key, keep_at_the_receiver
from strong_authentication import encode
from what_was_left_out import RECEIVER_INSIDE, bootstrap

REDIRECT = "https://partner.example.com/callback"


def register(tenant, body, token=None):
    """A registration at the tenant's registration endpoint."""
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return request("POST", f"{SERVER}/tenants/{tenant}/oauth2/register", body, headers)


def managed(method, address, token, body=None):
    """A call to a client's registration address with its registration
    access token."""
    return request(method, address, body, {"Authorization": f"Bearer {token}"})


def created(answer, what):
    """The registration answered, once it is `201`; the answer's text, which
    holds the secret and the token, is shown only when it is not."""
    check(answer.status == 201, what + ("" if answer.status == 201 else f" (answered {answer.status} {answer.text})"))
    return answer.json()


def refused(answer, status, error, what):
    said = answer.json() if answer.text else {}
    shown(f"answered {answer.status} {said.get('error')}: {said.get('error_description')}")
    check(answer.status == status and said.get("error") == error, f"{what}: {status} {error}")


# ---------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------

def two_tenants(tenant, other, suffix):
    step("Two tenants and their administrators")
    administrators = []
    for slug, name in [(tenant, "Acme"), (other, "Globex")]:
        said = cli("tenant", "create", "--slug", slug, "--name", name)
        check(slug in said, f"the command-line tool created {slug}")
        cli("keys", "rotate", "--tenant", slug)
        administrators.append(bootstrap(slug, f"operator-{suffix}@{slug}.example.com"))
    return administrators


def not_turned_on(tenant):
    step("A tenant that has not turned registration on")
    said = request("GET", f"{SERVER}/tenants/{tenant}/.well-known/openid-configuration").json()
    check("registration_endpoint" not in said or said["registration_endpoint"] is None,
          "discovery names no registration endpoint")
    answer = register(tenant, {"redirect_uris": [REDIRECT]})
    shown(f"POST /tenants/{tenant}/oauth2/register answered {answer.status}")
    check(answer.status == 404, "the registration endpoint is no address at all")


def turned_on(admin):
    step("The administrator turns registration on")
    application = admin.call("POST", "/applications", {"name": "Partners", "first_party": False})
    settings = admin.replace("/client-registration", {
        "enabled": True, "application_id": application["id"],
        "ways": ["initial_access_token", "software_statement"]})
    policy = settings["policy"]
    shown(f"ways {settings['ways']}, grants {policy['grant_types']}, "
          f"methods {policy['token_endpoint_auth_methods']}")
    check(settings["enabled"] and policy["grant_types"] == ["authorization_code"],
          "on, for clients of the code grant alone")
    check(policy["confidential_clients_without_pkce"] is False,
          "and every client that registers itself uses PKCE, unless the administrator says otherwise")
    said = request("GET", f"{SERVER}/tenants/{admin.tenant}/.well-known/openid-configuration").json()
    check(said.get("registration_endpoint") == f"{SERVER}/tenants/{admin.tenant}/oauth2/register",
          "discovery names the registration endpoint")
    made = admin.call("POST", "/client-registration/initial-access-tokens",
                      {"name": "Partner portal team", "max_registrations": 1})
    shown(f"an initial access token {made['hint']}, good for {made['max_registrations']} registration")
    check(made["max_registrations"] == 1, "an initial access token good for one registration")
    return application, made["initial_access_token"]


def a_registration_managed(admin, token):
    step("An application registers, reads its registration, changes it and removes itself")
    registered = created(register(admin.tenant, {"redirect_uris": [REDIRECT], "client_name": "Partner portal",
                                                 "scope": "openid"}, token), "registered with the token")
    client_id, address = registered["client_id"], registered["registration_client_uri"]
    shown(f"client {client_id}, its registration at {address}")
    check("client_secret" in registered and "registration_access_token" in registered,
          "with a secret and a registration access token, shown once")
    access = registered["registration_access_token"]
    client = admin.call("GET", f"/clients/{client_id}")
    check(client.get("registered") is True and client.get("require_pkce") is True,
          "the administrator sees a registered client, which uses PKCE")

    read = managed("GET", address, access)
    check(read.status == 200 and read.json().get("client_name") == "Partner portal",
          "it reads its registration back")
    changed = managed("PUT", address, access, {"client_id": client_id, "redirect_uris": [REDIRECT],
                                               "client_name": "Partner portal, renamed", "scope": "openid"})
    check(changed.status == 200 and changed.json().get("client_name") == "Partner portal, renamed",
          f"it changes its name (answered {changed.status})")
    renewed = changed.json()["registration_access_token"]
    refused(managed("GET", address, access), 401, "invalid_token",
            "the change replaced its registration access token: the old one is refused")
    removed = managed("DELETE", address, renewed)
    check(removed.status == 204, "it removes itself")
    check(admin.call("GET", f"/clients/{client_id}", expected=(404,)).get("code") is not None,
          "and the administrator finds it no more")

    refused(register(admin.tenant, {"redirect_uris": [REDIRECT]}, token), 401, "invalid_token",
            "the same initial access token, for a second registration")


def software_statements(admin, suffix):
    step("A software statement of an issuer the tenant trusts, and one of another")
    trusted, stranger = Key(f"directory-{suffix}"), Key(f"stranger-{suffix}")
    issuer = f"https://directory.example.com/{suffix}"
    named = admin.call("POST", "/client-registration/software-statement-issuers", {
        "issuer": issuer, "name": "Partner directory", "keys": [trusted.jwk]})
    check(named.get("issuer") == issuer, "the administrator names the directory, with its key")
    now = int(time.time())
    statement = trusted.signed({"iss": issuer, "iat": now, "exp": now + 300,
                                "client_name": "Expenses, as the directory says", "redirect_uris": [REDIRECT]})
    answer = created(register(admin.tenant, {"software_statement": statement, "client_name": "Expenses, as it says"}),
                     "registered with the statement")
    check(answer.get("client_name") == "Expenses, as the directory says",
          "what the statement says takes the place of what the application says")
    other = stranger.signed({"iss": f"https://elsewhere.example.com/{suffix}", "iat": now, "exp": now + 300,
                             "redirect_uris": [REDIRECT]})
    refused(register(admin.tenant, {"software_statement": other}), 400, "unapproved_software_statement",
            "a statement of an issuer the tenant does not trust")
    forged = stranger.signed({"iss": issuer, "iat": now, "exp": now + 300, "redirect_uris": [REDIRECT]})
    refused(register(admin.tenant, {"software_statement": forged}), 400, "invalid_software_statement",
            "a statement in the trusted issuer's name, signed by another key")


def keys_at_an_address(admin, suffix):
    step("An application whose keys are at its own address")
    path = f"/keys/{suffix}/jwks.json"
    first, second = Key(f"first-{suffix}"), Key(f"second-{suffix}")
    keep_at_the_receiver(path, json.dumps({"keys": [first.jwk]}))
    made = admin.call("POST", "/client-registration/initial-access-tokens",
                      {"name": "Payroll team", "max_registrations": 1})
    answer = created(register(admin.tenant, {"redirect_uris": [REDIRECT], "client_name": "Payroll",
                                             "token_endpoint_auth_method": "private_key_jwt",
                                             "jwks_uri": f"{RECEIVER_INSIDE}{path}"}, made["initial_access_token"]),
                     "registered with its key set address")
    client_id = answer["client_id"]
    check("client_secret" not in answer, "and no secret: it proves who it is with its keys")
    issuer = f"{SERVER}/tenants/{admin.tenant}"

    def introspected(key):
        now = int(time.time())
        assertion = key.signed({"iss": client_id, "sub": client_id, "aud": issuer, "iat": now,
                                "exp": now + 60, "jti": encode(secrets.token_bytes(16))})
        return post_form(f"{issuer}/oauth2/introspect", {"token": "unknown", "client_assertion_type": ASSERTION_TYPE,
                                                        "client_assertion": assertion})

    check(introspected(first).status == 200, "an assertion signed with its key is accepted")
    keep_at_the_receiver(path, json.dumps({"keys": [second.jwk]}))
    shown("the application rotates its key at its address; Hodor asks the address again for a key it "
          "does not know, at most once a minute")
    until("an assertion signed with the new key accepted", lambda: introspected(second).status == 200, seconds=90)
    check(True, "its next assertion, signed with the new key, is accepted")
    check(introspected(first).status == 401, "and one signed with the key it retired is refused")
    return client_id


def a_grant_the_policy_refuses(admin):
    step("A grant the policy does not allow")
    made = admin.call("POST", "/client-registration/initial-access-tokens",
                      {"name": "Reports team", "max_registrations": 1})
    refused(register(admin.tenant, {"redirect_uris": [REDIRECT],
                                    "grant_types": ["authorization_code", "client_credentials"]},
                     made["initial_access_token"]), 400, "invalid_client_metadata",
            "client_credentials, which no client that registers itself ever has")
    check(created(register(admin.tenant, {"redirect_uris": [REDIRECT]}, made["initial_access_token"]),
                  "the same registration without it, with the same token")["grant_types"] == ["authorization_code"],
          "the refusal spent nothing of the token")


def nothing_at_another_tenant(admin, other_admin, client_id):
    step("Nothing of one tenant's registrations is anything at another")
    made = admin.call("POST", "/client-registration/initial-access-tokens",
                      {"name": "Kept for Globex", "max_registrations": 1})
    application = other_admin.call("POST", "/applications", {"name": "Partners", "first_party": False})
    other_admin.replace("/client-registration", {"enabled": True, "application_id": application["id"]})
    refused(register(other_admin.tenant, {"redirect_uris": [REDIRECT]}, made["initial_access_token"]),
            401, "invalid_token", f"{admin.tenant}'s initial access token at {other_admin.tenant}")
    check(other_admin.call("GET", f"/clients/{client_id}", expected=(404,)).get("code") is not None,
          f"{other_admin.tenant}'s administrator finds no client of {admin.tenant}")
    issuers = other_admin.call("GET", "/client-registration/software-statement-issuers").get("items", [])
    check(issuers == [], f"{other_admin.tenant} trusts no issuer {admin.tenant} named")


def main():
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(line_buffering=True)
    suffix = format(int(time.time() * 1000), "x")
    tenant, other = f"acme-{suffix}", f"globex-{suffix}"
    try:
        admin, other_admin = two_tenants(tenant, other, suffix)
        not_turned_on(tenant)
        _, token = turned_on(admin)
        a_registration_managed(admin, token)
        software_statements(admin, suffix)
        client_id = keys_at_an_address(admin, suffix)
        a_grant_the_policy_refuses(admin)
        nothing_at_another_tenant(admin, other_admin, client_id)
    except Failed as failure:
        print(f"\nThe demonstration stopped: {failure}", file=sys.stderr)
        sys.exit(1)
    print("\nThe demonstration of Milestone 15 passed.")


if __name__ == "__main__":
    main()
