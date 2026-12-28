#!/usr/bin/env python3
"""The demonstration of Milestone 17: the FAPI 2.0 Security Profile.

Runs against the development stack and does what an administrator, a
bank's two clients and a person would do: a client held to the FAPI 2.0
Security Profile cannot be given a secret, nor have its ID tokens signed
with `RS256`; a good one is sent to the authorization endpoint without
pushing and refused; it pushes, the person signs in, and it redeems the
code with a DPoP proof; the token reads UserInfo with a new proof, and is
refused as `Bearer` and with a proof of another key; a proof sent twice is
refused; the refresh token is the same after two refreshes; then the
tenant's authority for client certificates is given to Hodor, a client of
`tls_client_auth` names the subject of its certificate, and gets a token
bound to that certificate at the address for mutual TLS, which is refused
without the certificate. Every answer is checked; the first one that is not
what it should be stops the demonstration with a non-zero exit status.

    docker compose -f deploy/docker/compose.yaml up --build --wait
    python3 deploy/demo/security_profile.py

It needs Python 3, Docker and `openssl`, and nothing outside Python's
standard library. The clients are played by the script, as in the
demonstration of Milestone 13, with P-256 keys made here. The certificates
are made with `openssl` in a folder of their own, removed at the end. The
address for mutual TLS is the stack's `edge` at port 8444, with a
certificate of its own authority, which the script does not check. The
plans of the conformance suite run in continuous integration, as
docs/operations/conformance.md says. See docs/operations/quick-start.md.
"""

import base64
import json
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from demo import Answer, Failed, NoRedirects, SERVER, check, cli, request, shown, step
from external_identities import post_form, query_of
from requests_and_claims import Key, SigningApplication, authorize, raw_signature, refused_at_the_client
from strong_authentication import REDIRECT_URI, encode, sha256, sign
from what_was_left_out import a_person, bootstrap, refused, signed_in

# The stack's address for mutual TLS, HODOR_MTLS_PUBLIC_URL of its server.
MTLS = os.environ.get("HODOR_MTLS_URL", "https://localhost:8444")
PROFILE_UNKEPT = "oauth.client_security_profile_unkept"


# ---------------------------------------------------------------------------
# DPoP, as a client does with a key of its own
# ---------------------------------------------------------------------------

class DpopKey(Key):
    """A P-256 key whose public half a client puts in each DPoP proof."""

    def proof(self, method, address, access_token=None):
        """A DPoP proof of this key for `method` at `address`, with the hash
        of `access_token` when it goes with one (RFC 9449, section 4.2)."""
        public = {name: self.jwk[name] for name in ("kty", "crv", "x", "y")}
        header = encode(json.dumps({"typ": "dpop+jwt", "alg": "ES256", "jwk": public}).encode())
        claims = {"jti": encode(secrets.token_bytes(16)), "htm": method, "htu": address, "iat": int(time.time())}
        if access_token is not None:
            claims["ath"] = encode(sha256(access_token.encode()))
        payload = encode(json.dumps(claims).encode())
        return f"{header}.{payload}.{encode(raw_signature(sign(self.private, f'{header}.{payload}'.encode())))}"

    def thumbprint(self):
        """The JWK thumbprint of RFC 7638, as `cnf.jkt` names the key."""
        members = json.dumps({name: self.jwk[name] for name in ("crv", "kty", "x", "y")},
                             separators=(",", ":"), sort_keys=True)
        return encode(sha256(members.encode()))


def claims_of(token):
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def userinfo(tenant, scheme, token, proof=None):
    headers = {"Authorization": f"{scheme} {token}"}
    if proof is not None:
        headers["DPoP"] = proof
    return request("GET", f"{SERVER}/tenants/{tenant}/oauth2/userinfo", None, headers)


# ---------------------------------------------------------------------------
# Mutual TLS, as a bank's server does with its certificate
# ---------------------------------------------------------------------------

def openssl(*arguments):
    done = subprocess.run(["openssl", *arguments], capture_output=True, text=True, check=False)
    check(done.returncode == 0, f"openssl {arguments[0]} succeeded" + ("" if done.returncode == 0 else f": {done.stderr}"))


def an_authority_and_a_certificate(folder, subject):
    """An authority, and a certificate it signs for `subject`, with a P-256
    key, as a bank's own authority would issue to its server."""
    at = lambda name: os.path.join(folder, name)  # noqa: E731
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", at("authority.key"), "-out", at("authority.crt"),
            "-subj", "/O=Example Bank/CN=Example Bank client authority",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    with open(at("client.ext"), "w", encoding="utf-8") as extensions:
        extensions.write("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                         "extendedKeyUsage=clientAuth\n")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", at("client.key"), "-out", at("client.csr"), "-subj", subject)
    openssl("x509", "-req", "-in", at("client.csr"), "-days", "1", "-CA", at("authority.crt"),
            "-CAkey", at("authority.key"), "-CAcreateserial", "-extfile", at("client.ext"),
            "-out", at("client.crt"))
    with open(at("authority.crt"), encoding="utf-8") as authority:
        return authority.read(), at("client.crt"), at("client.key")


def with_certificate(certificate, key):
    """An opener whose connections present `certificate`, or none. The
    stack's own authority signed the server's certificate: it is not
    checked, as nothing real is behind it."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if certificate is not None:
        context.load_cert_chain(certificate, key)
    return urllib.request.build_opener(NoRedirects, urllib.request.HTTPSHandler(context=context))


def post_at_the_alias(opener, address, fields):
    call = urllib.request.Request(address, data=urllib.parse.urlencode(fields).encode(), method="POST",
                                  headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with opener.open(call, timeout=30) as response:
            return Answer(response.status, response.headers, response.read())
    except urllib.error.HTTPError as error:
        return Answer(error.code, error.headers, error.read())
    except urllib.error.URLError as error:
        raise Failed(f"{address} could not be reached: {error.reason}") from error


def der_of(pem_file):
    with open(pem_file, encoding="utf-8") as pem:
        body = "".join(line for line in pem.read().splitlines() if not line.startswith("-----"))
    return base64.b64decode(body)


# ---------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------

def a_tenant_an_administrator_and_a_person(tenant, suffix, ana):
    step("A tenant, its administrator, and a person")
    check(tenant in cli("tenant", "create", "--slug", tenant, "--name", "Acme Bank"),
          f"the command-line tool created {tenant}")
    admin = bootstrap(tenant, f"operator-{suffix}@{tenant}.example.com")
    a_person(admin, ana, "Ana")
    application = admin.call("POST", "/applications", {"name": "Acme Bank online", "first_party": True})["id"]
    admin.call("POST", "/resource-servers", {
        "application_id": application, "audience": "https://payments.acme-bank.example", "name": "Payments",
        "scopes": [{"name": "payments:initiate", "description": "Initiates payments"}],
    })
    return admin, application


def what_the_profile_refuses_when_a_client_is_saved(admin, application):
    step("A client held to the profile cannot be given a secret, nor RS256")
    held = {"name": "Bank web", "type": "confidential", "security_profile": "fapi2_security",
            "grant_types": ["authorization_code", "refresh_token"], "redirect_uris": [REDIRECT_URI],
            "allowed_scopes": ["openid", "offline_access"], "require_pushed_authorization_requests": True,
            "dpop_bound_access_tokens": True}
    for what, settings in [
        ("a secret", {"authentication_method": "client_secret_basic"}),
        ("ID tokens signed with RS256", {"authentication_method": "private_key_jwt",
                                         "id_token_signed_response_alg": "RS256"}),
    ]:
        answer = request("POST", f"{SERVER}/tenants/{admin.tenant}/api/v1/administration/applications/{application}/clients",
                         {**held, **settings}, admin.headers)
        refused(answer, 422, PROFILE_UNKEPT, f"{what}, refused")
        shown(answer.json().get("detail", ""))
    created = admin.call("POST", f"/applications/{application}/clients",
                         {**held, "authentication_method": "private_key_jwt"})
    key = Key("bank-1")
    admin.call("POST", f"/clients/{created['id']}/keys", {"jwk": key.jwk})
    check(created.get("security_profile") == "fapi2_security" and created.get("require_pkce") is True,
          "with private_key_jwt and a key of its own, the client keeps the profile")
    issuer = f"{SERVER}/tenants/{admin.tenant}"
    return SigningApplication(admin.tenant, issuer, "Bank web", created["id"], key)


def a_request_that_was_not_pushed(browser, bank):
    step("A request that was not pushed")
    parameters, _ = bank.parameters()
    _, location = authorize(browser, bank.tenant, parameters)
    refused_at_the_client(location, "invalid_request", "the authorization endpoint without pushing")


def pushed_signed_in_and_redeemed_with_a_proof(browser, bank, dpop):
    step("Pushed, signed in, and the code redeemed with a DPoP proof")
    parameters, verifier = bank.parameters(scope="openid offline_access")
    pushed = bank.push(parameters)
    check(pushed.status == 201 and pushed.json().get("expires_in", 600) < 600,
          "the request was pushed, and its reference lives less than 600 seconds"
          + ("" if pushed.status == 201 else f" (answered {pushed.status} {pushed.text})"))
    _, location = authorize(browser, bank.tenant, {"client_id": bank.client_id,
                                                   "request_uri": pushed.json()["request_uri"]})
    back = query_of(location)
    check(back.get("iss") == bank.issuer and "code" in back, "the answer names the issuer, as the profile asks")
    address = f"{SERVER}/tenants/{bank.tenant}/oauth2/token"
    answer = post_form(address, bank.authenticated({
        "grant_type": "authorization_code", "code": back["code"], "redirect_uri": REDIRECT_URI,
        "code_verifier": verifier}), {"DPoP": dpop.proof("POST", address)})
    check(answer.status == 200 and answer.json().get("token_type") == "DPoP",
          "the code was redeemed with an assertion and a proof, for a DPoP token"
          + ("" if answer.status == 200 else f" (answered {answer.status} {answer.text})"))
    tokens = answer.json()
    check(claims_of(tokens["access_token"]).get("cnf", {}).get("jkt") == dpop.thumbprint(),
          "the access token is bound to the key of the proof")
    return tokens


def userinfo_with_its_proof_alone(tenant, access, dpop):
    step("UserInfo with the bound token: a new proof, never Bearer, never another key")
    address = f"{SERVER}/tenants/{tenant}/oauth2/userinfo"
    check(userinfo(tenant, "DPoP", access, dpop.proof("GET", address, access)).status == 200,
          "read with the token and a new proof of its key")
    answer = userinfo(tenant, "Bearer", access)
    check(answer.status == 401, "the same token as Bearer: 401")
    other = DpopKey("other")
    answer = userinfo(tenant, "DPoP", access, other.proof("GET", address, access))
    check(answer.status == 401, "the same token with a proof of another key: 401")
    shown(answer.headers.get("WWW-Authenticate", ""))
    proof = dpop.proof("GET", address, access)
    check(userinfo(tenant, "DPoP", access, proof).status == 200, "a proof, once")
    again = userinfo(tenant, "DPoP", access, proof)
    check(again.status == 401, "the same proof again: 401")
    shown(again.headers.get("WWW-Authenticate", ""))


def a_refresh_token_that_stays(bank, tokens, dpop):
    step("Refreshed twice, and the refresh token stays the same")
    address = f"{SERVER}/tenants/{bank.tenant}/oauth2/token"
    refresh = tokens.get("refresh_token")
    check(refresh is not None, "the first answer held a refresh token")
    for time_ in ("first", "second"):
        answer = post_form(address, bank.authenticated({"grant_type": "refresh_token", "refresh_token": refresh}),
                           {"DPoP": dpop.proof("POST", address)})
        check(answer.status == 200 and answer.json().get("refresh_token") == refresh,
              f"the {time_} refresh answered the same refresh token"
              + ("" if answer.status == 200 else f" (answered {answer.status} {answer.text})"))
    answer = post_form(address, bank.authenticated({"grant_type": "refresh_token", "refresh_token": refresh}))
    check(answer.status == 400, f"without a proof of the key: {answer.status} {answer.json().get('error')}")


def a_client_of_its_certificate(admin, application, folder):
    step("An authority for client certificates, and a client of tls_client_auth")
    authority, certificate, key = an_authority_and_a_certificate(
        folder, "/C=GB/O=Example Bank/CN=payments.bank.example")
    admin.call("POST", "/client-certificate-authorities", {"name": "Example Bank", "certificate": authority})
    shown("the tenant trusts Example Bank's authority for its clients' certificates")
    created = admin.call("POST", f"/applications/{application}/clients", {
        "name": "Bank payments", "type": "confidential", "security_profile": "fapi2_security",
        "grant_types": ["client_credentials"], "allowed_scopes": ["payments:initiate"],
        "authentication_method": "tls_client_auth",
        "tls_client_auth_subject_dn": "CN=payments.bank.example,O=Example Bank,C=GB",
        "tls_client_certificate_bound_access_tokens": True,
    })
    discovery = request("GET", f"{SERVER}/tenants/{admin.tenant}/.well-known/openid-configuration").json()
    alias = discovery.get("mtls_endpoint_aliases", {}).get("token_endpoint", "")
    check(alias == f"{MTLS}/tenants/{admin.tenant}/oauth2/token", f"discovery names the token endpoint at {alias}")

    asked = {"grant_type": "client_credentials", "client_id": created["id"], "scope": "payments:initiate"}
    answer = post_at_the_alias(with_certificate(certificate, key), alias, asked)
    check(answer.status == 200, "a token through the alias, with the certificate alone"
          + ("" if answer.status == 200 else f" (answered {answer.status} {answer.text})"))
    bound = claims_of(answer.json()["access_token"]).get("cnf", {}).get("x5t#S256")
    check(bound == encode(sha256(der_of(certificate))), "bound to the certificate's thumbprint")
    shown(f"cnf.x5t#S256 {bound}")
    answer = post_at_the_alias(with_certificate(None, None), alias, asked)
    check(answer.status == 401 and answer.json().get("error") == "invalid_client",
          "without the certificate: 401 invalid_client")


def main():
    sys.stdout.reconfigure(line_buffering=True)
    suffix = format(int(time.time() * 1000), "x")
    tenant, ana = f"acme-bank-{suffix}", f"ana-{suffix}@example.com"
    try:
        admin, application = a_tenant_an_administrator_and_a_person(tenant, suffix, ana)
        bank = what_the_profile_refuses_when_a_client_is_saved(admin, application)
        browser = signed_in(tenant, ana)
        a_request_that_was_not_pushed(browser, bank)
        dpop = DpopKey("dpop")
        tokens = pushed_signed_in_and_redeemed_with_a_proof(browser, bank, dpop)
        userinfo_with_its_proof_alone(tenant, tokens["access_token"], dpop)
        a_refresh_token_that_stays(bank, tokens, dpop)
        with tempfile.TemporaryDirectory(prefix="hodor-demonstration-") as folder:
            a_client_of_its_certificate(admin, application, folder)
    except Failed as failure:
        print(f"\nThe demonstration stopped: {failure}", file=sys.stderr)
        sys.exit(1)
    print("\nThe demonstration of Milestone 17 passed. The FAPI 2.0 Security Profile plan runs in its eight "
          "variants in continuous integration: docs/operations/conformance.md.")


if __name__ == "__main__":
    main()
