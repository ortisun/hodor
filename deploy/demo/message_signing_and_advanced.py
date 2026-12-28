#!/usr/bin/env python3
"""The demonstration of Milestone 18: FAPI 2.0 Message Signing and FAPI 1.0
Advanced.

Runs against the development stack and does what an administrator, a
bank's three clients and a person would do: a client held to FAPI 2.0
Message Signing pushes a request object that would live 70 minutes and is
refused, then a good one, and reads its answer in JARM, signed by the
tenant; a resource server introspects the client's token asking for a
signed answer and checks it; a client held to FAPI 1.0 Advanced signs in
with `code id_token` and checks `s_hash` and `c_hash`, redeems the code
with its certificate, and is refused `code` without JARM; then it asks for
its ID tokens encrypted and opens one with its own key. Every answer is
checked; the first one that is not what it should be stops the
demonstration with a non-zero exit status.

    docker compose -f deploy/docker/compose.yaml up --build --wait
    python3 deploy/demo/message_signing_and_advanced.py

It needs Python 3, Docker and `openssl`, and nothing outside Python's
standard library. The clients are played by the script, as in the
demonstration of Milestone 17, with P-256 keys made here; the ID token is
opened with the key agreement written here and `openssl` for AES. The
client's certificate is made with `openssl` in a folder of its own, removed
at the end. The plans of the conformance suite run in continuous
integration, as docs/operations/conformance.md says. See
docs/operations/quick-start.md.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time

from demo import SERVER, Failed, check, request, shown, step
from external_identities import post_form, query_of
from answers_through_the_browser import fragment_of, left_half_hash
from requests_and_claims import Key, SigningApplication, authorize
from security_profile import (MTLS, DpopKey, a_tenant_an_administrator_and_a_person, claims_of, der_of, openssl,
                              post_at_the_alias, with_certificate)
from strong_authentication import G, N, REDIRECT_URI, decode, encode, point_multiply, sha256
from what_was_left_out import signed_in

INTROSPECTION_JWT = "application/token-introspection+jwt"
SCOPE = "openid payments:initiate"


# ---------------------------------------------------------------------------
# Signed requests, as the bank's clients make them
# ---------------------------------------------------------------------------

def signed_request(client, parameters, lifetime=300):
    """`parameters` as a request object of `client`, for the tenant, with an
    `nbf` of now and an `exp` `lifetime` seconds after it."""
    now = int(time.time())
    return client.key.signed({"iss": client.client_id, "aud": client.issuer, "nbf": now, "exp": now + lifetime,
                              **parameters}, kind="oauth-authz-req+jwt")


def push_signed(client, parameters, lifetime=300):
    """Pushes `parameters` inside a signed request object."""
    return client.push({"client_id": client.client_id, "request": signed_request(client, parameters, lifetime)})


def pushed_reference(client, parameters):
    answer = push_signed(client, parameters)
    check(answer.status == 201, "the signed request object was pushed"
          + ("" if answer.status == 201 else f" (answered {answer.status} {answer.text})"))
    return answer.json()["request_uri"]


# ---------------------------------------------------------------------------
# An encrypted ID token, opened as the client does with its own key
# ---------------------------------------------------------------------------

class EncryptionKey:
    """A P-256 key of `use` `enc`, whose public half the client gives Hodor."""

    def __init__(self, kid):
        self.private = secrets.randbelow(N - 1) + 1
        x, y = point_multiply(self.private, G)
        self.jwk = {"kty": "EC", "crv": "P-256", "kid": kid, "use": "enc", "alg": "ECDH-ES",
                    "x": encode(x.to_bytes(32, "big")), "y": encode(y.to_bytes(32, "big"))}

    def agreed(self, header):
        """The content encryption key of `ECDH-ES` for `A128CBC-HS256`: the
        shared secret with the sender's ephemeral key, through the Concat
        KDF of RFC 7518, section 4.6.2."""
        epk = header["epk"]
        point = (int.from_bytes(decode(epk["x"]), "big"), int.from_bytes(decode(epk["y"]), "big"))
        shared = point_multiply(self.private, point)[0].to_bytes(32, "big")
        field = lambda value: len(value).to_bytes(4, "big") + value  # noqa: E731
        other = (field(header["enc"].encode()) + field(decode(header.get("apu", ""))) +
                 field(decode(header.get("apv", ""))) + (256).to_bytes(4, "big"))
        return hashlib.sha256((1).to_bytes(4, "big") + shared + other).digest()

    def opened(self, token):
        """The plaintext of `token`, a JSON Web Encryption in its compact
        form, after its tag is checked (RFC 7516 and RFC 7518, section 5.2)."""
        protected, wrapped, iv, ciphertext, tag = token.split(".")
        header = json.loads(decode(protected))
        check(header.get("alg") == "ECDH-ES" and header.get("enc") == "A128CBC-HS256" and wrapped == "",
              f"encrypted with ECDH-ES and A128CBC-HS256 (header {header.get('alg')} {header.get('enc')})")
        key = self.agreed(header)
        aad = protected.encode()
        mac = hmac.new(key[:16], aad + decode(iv) + decode(ciphertext) + (len(aad) * 8).to_bytes(8, "big"),
                       hashlib.sha256).digest()[:16]
        check(hmac.compare_digest(mac, decode(tag)), "the authentication tag is good")
        done = subprocess.run(["openssl", "enc", "-d", "-aes-128-cbc", "-K", key[16:].hex(), "-iv", decode(iv).hex()],
                              input=decode(ciphertext), capture_output=True, check=False)
        check(done.returncode == 0, "openssl decrypted it" + ("" if done.returncode == 0 else f": {done.stderr}"))
        return header, done.stdout.decode()


def a_certificate(folder):
    """A self-signed certificate and its P-256 key: FAPI 1.0 binds the tokens
    of a client of `private_key_jwt` to whatever certificate it presents."""
    certificate, key = os.path.join(folder, "client.crt"), os.path.join(folder, "client.key")
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
            "-keyout", key, "-out", certificate, "-subj", "/O=Example Bank/CN=online.bank.example")
    return certificate, key


# ---------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------

def a_client_of_message_signing(admin, application):
    step("A client of FAPI 2.0 Message Signing")
    created = admin.call("POST", f"/applications/{application}/clients", {
        "name": "Bank signing", "type": "confidential", "security_profile": "fapi2_message_signing",
        "grant_types": ["authorization_code"], "redirect_uris": [REDIRECT_URI],
        "allowed_scopes": ["openid", "payments:initiate"], "authentication_method": "private_key_jwt",
        "require_pushed_authorization_requests": True, "dpop_bound_access_tokens": True,
        "id_token_signed_response_alg": "ES256", "authorization_signed_response_alg": "ES256",
    })
    key = Key("signing-1")
    admin.call("POST", f"/clients/{created['id']}/keys", {"jwk": key.jwk})
    check(created.get("security_profile") == "fapi2_message_signing",
          "a client of private_key_jwt with a key of its own keeps the profile")
    return SigningApplication(admin.tenant, f"{SERVER}/tenants/{admin.tenant}", "Bank signing", created["id"], key)


def a_request_object_of_seventy_minutes(bank):
    step("A request object that would live 70 minutes")
    parameters, _ = bank.parameters(scope=SCOPE, response_mode="query.jwt")
    answer = push_signed(bank, parameters, lifetime=70 * 60)
    check(answer.status == 400 and answer.json().get("error") == "invalid_request_object",
          f"its exp 70 minutes after its nbf: {answer.status} {answer.json().get('error')}")
    shown(answer.json().get("error_description", ""))
    answer = bank.push(parameters)
    check(answer.status == 400 and answer.json().get("error") == "invalid_request",
          f"the parameters in the form, with no request object: {answer.status} {answer.json().get('error')}")


def a_good_one_answered_in_jarm(browser, bank, dpop):
    step("A good one, answered in JARM")
    parameters, verifier = bank.parameters(scope=SCOPE, response_mode="query.jwt")
    reference = pushed_reference(bank, parameters)
    _, location = authorize(browser, bank.tenant, {"client_id": bank.client_id, "request_uri": reference})
    back = query_of(location)
    check(location.startswith(REDIRECT_URI) and "response" in back and "code" not in back,
          "the browser was sent back with the answer in `response`, the code inside it"
          + ("" if "response" in back else f" (sent to {location})"))
    answer = bank.checked(back["response"], "the signed answer")
    check(answer.get("iss") == bank.issuer and answer.get("aud") in (bank.client_id, [bank.client_id])
          and answer.get("state") == parameters["state"] and "code" in answer and "exp" in answer,
          "it names the tenant, the client and the state, and holds the code")
    shown(f"the answer: iss {answer['iss']}, aud {answer['aud']}, exp {answer['exp']}")
    address = f"{SERVER}/tenants/{bank.tenant}/oauth2/token"
    redeemed = post_form(address, bank.authenticated({
        "grant_type": "authorization_code", "code": answer["code"], "redirect_uri": REDIRECT_URI,
        "code_verifier": verifier}), {"DPoP": dpop.proof("POST", address)})
    check(redeemed.status == 200 and redeemed.json().get("token_type") == "DPoP",
          "the code was redeemed with an assertion and a DPoP proof"
          + ("" if redeemed.status == 200 else f" (answered {redeemed.status} {redeemed.text})"))
    return redeemed.json()["access_token"]


def a_resource_server_introspects(admin, application, bank, access, dpop):
    step("A resource server introspects, asking for a JWT")
    server = admin.call("POST", f"/applications/{application}/clients", {
        "name": "Payments", "type": "confidential", "grant_types": ["client_credentials"],
        "authentication_method": "client_secret_basic", "allowed_scopes": [],
        "introspection_signed_response_alg": "ES256",
    })
    basic = base64.b64encode(f"{server['id']}:{server['client_secret']}".encode()).decode()
    answer = post_form(f"{SERVER}/tenants/{admin.tenant}/oauth2/introspect", {"token": access},
                       {"Authorization": f"Basic {basic}", "Accept": INTROSPECTION_JWT})
    check(answer.status == 200 and answer.headers.get("Content-Type", "").startswith(INTROSPECTION_JWT),
          f"answered {INTROSPECTION_JWT}" + ("" if answer.status == 200 else f" (answered {answer.status})"))
    token = answer.text
    check(json.loads(decode(token.split(".")[0])).get("typ") == "token-introspection+jwt",
          "its header says typ token-introspection+jwt")
    signed = bank.checked(token, "the introspection answer")
    told = signed.get("token_introspection", {})
    check(signed.get("iss") == bank.issuer and signed.get("aud") == server["id"],
          "it names the tenant as its issuer and the resource server's client as its audience")
    check(told.get("active") is True and told.get("client_id") == bank.client_id
          and told.get("cnf", {}).get("jkt") == dpop.thumbprint(),
          "the token is active, the bank's, and bound to the key of the proof")
    shown(f"token_introspection: active, scope {told.get('scope')}, cnf.jkt {told['cnf']['jkt']}")


def a_client_of_fapi1_advanced(admin, application):
    step("A client of FAPI 1.0 Advanced")
    created = admin.call("POST", f"/applications/{application}/clients", {
        "name": "Bank advanced", "type": "confidential", "security_profile": "fapi1_advanced",
        "grant_types": ["authorization_code"], "response_types": ["code id_token", "code"],
        "redirect_uris": [REDIRECT_URI], "allowed_scopes": ["openid"],
        "authentication_method": "private_key_jwt", "tls_client_certificate_bound_access_tokens": True,
        "id_token_signed_response_alg": "ES256", "authorization_signed_response_alg": "ES256",
    })
    key = Key("advanced-1")
    admin.call("POST", f"/clients/{created['id']}/keys", {"jwk": key.jwk})
    check(created.get("security_profile") == "fapi1_advanced", "the client keeps the profile")
    return SigningApplication(admin.tenant, f"{SERVER}/tenants/{admin.tenant}", "Bank advanced", created["id"], key)


def hybrid_sign_in(browser, bank):
    """Pushes a signed request for `code id_token` and signs in: the
    parameters, the verifier and the fragment the browser is sent back with."""
    parameters, verifier = bank.parameters(response_type="code id_token")
    reference = pushed_reference(bank, parameters)
    _, location = authorize(browser, bank.tenant, {"client_id": bank.client_id, "request_uri": reference})
    back = fragment_of(location)
    check(back.get("state") == parameters["state"] and "code" in back and "id_token" in back,
          "the code, the ID token and the state came back in the fragment")
    return parameters, verifier, back


def hashes_checked(identity, back, parameters):
    check(identity.get("nonce") == parameters["nonce"], "the ID token carries the nonce of the request")
    check(identity.get("s_hash") == left_half_hash(back["state"]), "its s_hash is that of the state")
    check(identity.get("c_hash") == left_half_hash(back["code"]), "its c_hash is that of the code")
    shown(f"s_hash {identity['s_hash']}, c_hash {identity['c_hash']}")


def signed_in_with_code_id_token(browser, bank, folder):
    step("Signed in with code id_token")
    parameters, verifier, back = hybrid_sign_in(browser, bank)
    hashes_checked(bank.checked(back["id_token"], "the ID token of the fragment"), back, parameters)
    certificate, key = a_certificate(folder)
    discovery = request("GET", f"{SERVER}/tenants/{bank.tenant}/.well-known/openid-configuration").json()
    alias = discovery.get("mtls_endpoint_aliases", {}).get("token_endpoint", "")
    check(alias == f"{MTLS}/tenants/{bank.tenant}/oauth2/token", f"discovery names the token endpoint at {alias}")
    fields = {"grant_type": "authorization_code", "code": back["code"], "redirect_uri": REDIRECT_URI,
              "code_verifier": verifier}
    without = post_at_the_alias(with_certificate(None, None), alias, bank.authenticated(fields))
    check(without.status == 400 and without.json().get("error") == "invalid_request",
          f"without a certificate: {without.status} {without.json().get('error')}")
    answer = post_at_the_alias(with_certificate(certificate, key), alias, bank.authenticated(fields))
    check(answer.status == 200, "redeemed with an assertion, at the address for mutual TLS, with the certificate"
          + ("" if answer.status == 200 else f" (answered {answer.status} {answer.text})"))
    bound = claims_of(answer.json()["access_token"]).get("cnf", {}).get("x5t#S256")
    check(bound == encode(sha256(der_of(certificate))), "the access token is bound to the certificate")
    shown(f"cnf.x5t#S256 {bound}")


def code_alone_without_jarm(bank):
    step("code alone, without JARM")
    parameters, _ = bank.parameters()
    answer = push_signed(bank, parameters)
    check(answer.status == 400 and answer.json().get("error") == "invalid_request",
          f"code in no mode of JARM: {answer.status} {answer.json().get('error')}")
    shown(answer.json().get("error_description", ""))


def an_encrypted_id_token(admin, browser, bank):
    step("An encrypted ID token")
    key = EncryptionKey("advanced-enc-1")
    admin.call("POST", f"/clients/{bank.client_id}/keys", {"jwk": key.jwk})
    changed = admin.call("PATCH", f"/clients/{bank.client_id}", {"id_token_encrypted_response_alg": "ECDH-ES"})
    check(changed.get("id_token_encrypted_response_alg") == "ECDH-ES"
          and changed.get("id_token_encrypted_response_enc") == "A128CBC-HS256",
          "the client asks for its ID tokens encrypted with ECDH-ES, A128CBC-HS256 unless given")
    parameters, _, back = hybrid_sign_in(browser, bank)
    check(back["id_token"].count(".") == 4, "the ID token of the fragment is encrypted: five parts")
    header, inside = key.opened(back["id_token"])
    check(header.get("cty") == "JWT" and header.get("kid") == "advanced-enc-1",
          "its header says cty JWT and names the client's key")
    shown(f"header: alg {header['alg']}, enc {header['enc']}, kid {header['kid']}, cty {header['cty']}")
    hashes_checked(bank.checked(inside, "the signed ID token inside"), back, parameters)


def main():
    sys.stdout.reconfigure(line_buffering=True)
    suffix = format(int(time.time() * 1000), "x")
    tenant, ana = f"acme-bank-{suffix}", f"ana-{suffix}@example.com"
    try:
        admin, application = a_tenant_an_administrator_and_a_person(tenant, suffix, ana)
        signing = a_client_of_message_signing(admin, application)
        a_request_object_of_seventy_minutes(signing)
        browser = signed_in(tenant, ana)
        dpop = DpopKey("dpop")
        access = a_good_one_answered_in_jarm(browser, signing, dpop)
        a_resource_server_introspects(admin, application, signing, access, dpop)
        advanced = a_client_of_fapi1_advanced(admin, application)
        with tempfile.TemporaryDirectory(prefix="hodor-demonstration-") as folder:
            signed_in_with_code_id_token(browser, advanced, folder)
        code_alone_without_jarm(advanced)
        an_encrypted_id_token(admin, browser, advanced)
    except Failed as failure:
        print(f"\nThe demonstration stopped: {failure}", file=sys.stderr)
        sys.exit(1)
    print("\nThe demonstration of Milestone 18 passed. The FAPI 1.0 Advanced plan runs in its eight variants, and "
          "the Message Signing plan with signed requests and with JARM, in continuous integration: "
          "docs/operations/conformance.md.")


if __name__ == "__main__":
    main()
