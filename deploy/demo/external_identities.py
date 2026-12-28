#!/usr/bin/env python3
"""The demonstration of Milestone 2: signing in with external identities.

Runs against the development stack and does what a person would do in a
browser, through the development providers of the stack: an OpenID Connect
provider, the same provider answering as GitLab, LinkedIn and Facebook, an
LDAP directory and a SAML identity provider. Every answer is
checked; the first one that is not what it should be stops the
demonstration with a non-zero exit status.

    docker compose -f deploy/docker/compose.yaml up --build --wait
    python3 deploy/demo/external_identities.py

It needs Python 3 and Docker, and nothing outside the standard library.
See docs/operations/quick-start.md.
"""

import base64
import html
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from demo import (
    CLI_DATABASE_URL,
    compose,
    MAIL,
    SERVER,
    Browser,
    ended_signed_in,
    from_the_link,
    Failed,
    OPENER,
    Answer,
    check,
    link_from_message,
    request,
    shown,
    step,
    until,
)

SAML_PROVIDER = os.environ.get("HODOR_SAML_PROVIDER_URL", "http://localhost:9500")
# Where a browser on this machine reaches the development provider. Hodor
# reaches it as `provider:9400`, and sends a browser there for Facebook,
# whose login dialog is at the provider's issuer.
PROVIDER = os.environ.get("HODOR_PROVIDER_URL", "http://localhost:9400")
SAML_CERTIFICATE = Path(__file__).resolve().parent.parent / "dev-saml-provider" / "certificate.pem"
SAML_ENTITY_ID = "urn:hodor:development-saml-provider"

# Made for each run, so that no list of breached passwords holds it: the
# server refuses a new password that one does (Decision 0107).
PASSWORD = "demonstration-" + secrets.token_urlsafe(18)
# The one person of the development directory, deploy/dev-directory/people.ldif.
DORA = ("dora", "dora-directory-password")


def cli(*arguments, environment=()):
    """Runs `hodor-cli` in the stack, as an operator would, with extra
    environment variables such as the client secret."""
    extra = [part for name, value in environment for part in ("-e", f"{name}={value}")]
    command = [
        *compose(), "run", "--rm", "--no-deps", "-T",
        "--entrypoint", "/usr/local/bin/hodor-cli",
        "-e", f"HODOR_DATABASE_URL={CLI_DATABASE_URL}", *extra,
        "server", *arguments,
    ]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise Failed(f"hodor-cli {' '.join(arguments)} failed:\n{done.stdout}{done.stderr}")
    return done.stdout.strip()


def post_form(url, fields, headers=None):
    """Posts a form, as a page of another site makes a browser do."""
    data = urllib.parse.urlencode(fields).encode()
    headers = {"Content-Type": "application/x-www-form-urlencoded", **(headers or {})}
    call = urllib.request.Request(url, data=data, method="POST", headers=headers)
    try:
        with OPENER.open(call, timeout=30) as response:
            return Answer(response.status, response.headers, response.read())
    except urllib.error.HTTPError as error:
        return Answer(error.code, error.headers, error.read())
    except urllib.error.URLError as error:
        raise Failed(f"{url} could not be reached: {error.reason}") from error


def hidden_fields(page):
    """The hidden fields of the form on a page, and where it is posted."""
    fields = {
        name: html.unescape(value)
        for name, value in re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)">', page)
    }
    action = re.search(r'<form method="post" action="([^"]+)"', page)
    return fields, html.unescape(action.group(1)) if action else None


def query_of(address):
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(address).query))


def completed(answer):
    return answer.status == 200 and answer.json().get("status") == "completed"


def rejected(answer):
    return answer.status == 200 and answer.json().get("status") == "rejected"


def leave(browser, tenant, alias):
    """Starts a sign-in and chooses a provider: the address to go to."""
    started = browser.call("POST", f"/tenants/{tenant}/interaction/sign-in")
    if started.status != 201:
        raise Failed(f"a sign-in could not be started in {tenant}: {started.status}")
    chosen = browser.call("POST", f"/tenants/{tenant}/interaction/sign-in/providers/{alias}")
    if chosen.status != 200:
        raise Failed(f"{alias} could not be chosen in {tenant}: {chosen.status} {chosen.text}")
    return chosen.json()["redirect"]


def through_openid(browser, tenant, subject, email, vouched=True):
    """A whole sign-in through the development OpenID Connect provider."""
    address = leave(browser, tenant, "development")
    sent = query_of(address)
    authorize = request("GET", address)
    check(authorize.status == 200 and "Development provider" in authorize.text,
          "the browser is at the provider's sign-in page")
    provider = address.split("/authorize", 1)[0]
    decided = post_form(f"{provider}/authorize/decision", {
        **{name: sent[name] for name in ("redirect_uri", "state", "nonce", "code_challenge",
                                          "code_challenge_method")},
        "subject": subject,
        "email": email,
        "email_verified": "true" if vouched else "false",
        "name": "Bia Example",
        "decision": "allow",
    })
    back = decided.headers.get("Location", "")
    answer = query_of(back)
    check(decided.status == 303 and back.startswith(sent["redirect_uri"]) and "code" in answer,
          "the provider sends the browser back to Hodor's page with a code")
    return browser.call("POST", f"/tenants/{tenant}/interaction/sign-in/providers/development/callback",
                        {"code": answer["code"], "state": answer["state"]})


def through_shape(browser, tenant, alias, subject, email, vouched=True, link=False):
    """A whole sign-in, or with `link` a link from the account page, through
    the development provider answering as GitLab, LinkedIn or Facebook,
    whose provider in the tenant is `alias`."""
    if link:
        begun = browser.call("POST", f"/tenants/{tenant}/interaction/links/{alias}")
        if begun.status != 200:
            raise Failed(f"{alias} could not be linked in {tenant}: {begun.status} {begun.text}")
        address = begun.json()["redirect"]
    else:
        address = leave(browser, tenant, alias)
    # Facebook's login dialog is at the provider's issuer, by the name Hodor
    # knows it by.
    address = address.replace("http://provider:9400", PROVIDER, 1)
    sent = query_of(address)
    page = request("GET", address)
    check(page.status == 200 and "Development provider, as" in page.text,
          f"the browser is at the sign-in page of {alias}")
    _, action = hidden_fields(page.text)
    provider = urllib.parse.urlsplit(address)
    decided = post_form(f"{provider.scheme}://{provider.netloc}{action}", {
        **{name: sent.get(name, "") for name in ("redirect_uri", "state", "nonce", "code_challenge",
                                                  "code_challenge_method")},
        "subject": subject,
        "email": email,
        "email_verified": "true" if vouched else "false",
        "name": "Lia Example",
        "decision": "allow",
    })
    back = decided.headers.get("Location", "")
    answer = query_of(back)
    check(decided.status == 303 and back.startswith(sent["redirect_uri"]) and "code" in answer,
          f"{alias} sends the browser back to Hodor's page with a code")
    path = f"/tenants/{tenant}/interaction/links/{alias}/callback" if link \
        else f"/tenants/{tenant}/interaction/sign-in/providers/{alias}/callback"
    return sent, browser.call("POST", path, {"code": answer["code"], "state": answer["state"]})


def through_saml(browser, tenant, subject, email, tamper=None):
    """A whole sign-in through the development SAML identity provider.
    `tamper`, if given, changes the signed response on its way back."""
    address = leave(browser, tenant, "corp")
    sent = query_of(address)
    check(address.startswith(f"{SAML_PROVIDER}/sso?") and "SAMLRequest" in sent and "RelayState" in sent,
          "the browser is sent to the SAML identity provider with a request and a relay state")
    page = request("GET", address)
    fields, _ = hidden_fields(page.text)
    decided = post_form(f"{SAML_PROVIDER}/sso/decision", {
        **fields, "subject": subject, "email": email, "name": "Sam Example", "decision": "allow",
    })
    posted, consumer = hidden_fields(decided.text)
    check(decided.status == 200 and "SAMLResponse" in posted and consumer,
          "the identity provider gives the browser a signed response to post to Hodor")
    response = posted["SAMLResponse"]
    if tamper is not None:
        xml = base64.b64decode(response).decode()
        changed = tamper(xml)
        check(changed != xml, "on its way, the signed response is changed")
        response = base64.b64encode(changed.encode()).decode()
    # The identity provider's page makes the browser post it: from its own
    # site, so no cookie of Hodor's goes with it.
    arrived = post_form(consumer, {"SAMLResponse": response, "RelayState": posted["RelayState"]},
                        headers={"Origin": SAML_PROVIDER})
    back = arrived.headers.get("Location", "")
    carried = query_of(back)
    check(arrived.status == 303 and carried.get("binding") == "saml" and "receipt" in carried,
          "Hodor keeps the response unread and sends the browser to its page with a receipt")
    return browser.call("POST", f"/tenants/{tenant}/interaction/sign-in/providers/corp/callback",
                        {"state": carried["state"], "receipt": carried["receipt"]})


def who(browser, tenant):
    answer = browser.call("GET", f"/tenants/{tenant}/interaction/session")
    return answer.json().get("user_id") if answer.status == 200 else None


def a_provider(tenant):
    step("A provider")
    said = cli("tenant", "create", "--slug", tenant, "--name", "Acme", "--open-registration")
    check(said.startswith(f"created {tenant} "), f"the command-line tool created {tenant}")
    said = cli("provider", "add", "--tenant", tenant, "--alias", "development",
               "--name", "Development provider", "--issuer", "http://provider:9400", "--client-id", "hodor",
               environment=[("HODOR_PROVIDER_CLIENT_SECRET", "development-client-secret")])
    check(said.startswith("created development enabled"), "the command-line tool added the OpenID Connect provider")
    shown(said.splitlines()[-1])
    offered = request("GET", f"{SERVER}/tenants/{tenant}/interaction/sign-in/providers").json().get("providers", [])
    check([provider["alias"] for provider in offered] == ["development"],
          "the sign-in page offers it")


def the_first_sign_in(tenant, subject, email):
    step("The first sign-in")
    browser = Browser()
    answer = through_openid(browser, tenant, subject, email)
    check(completed(answer), f"{email} signed in through the provider and was created")
    user = who(browser, tenant)
    check(user is not None, "the server says who is signed in")
    shown(f"user {user}")
    return user


def the_second_sign_in(tenant, subject, email, user):
    step("The second sign-in")
    browser = Browser()
    answer = through_openid(browser, tenant, subject, email)
    check(completed(answer) and who(browser, tenant) == user, "the same external identity is the same user")


def no_takeover(tenant):
    step("No takeover")
    address = f"ana-{int(time.time() * 1000):x}@example.com"
    asked = request("POST", f"{SERVER}/tenants/{tenant}/interaction/registration", {"email": address})
    check(asked.status == 202, f"{address} asks to register with a password")
    _, token = link_from_message(address, tenant)
    browser, done = from_the_link(tenant, "registration", token, PASSWORD)
    check(ended_signed_in(browser, done), f"{address} has an account with a password, and is signed in")
    answer = through_openid(Browser(), tenant, "someone-else", address)
    check(rejected(answer), "someone at the provider with the same address, vouched for, is refused")
    own = Browser().sign_in(tenant, address, PASSWORD)
    check(completed(own), f"{address} still signs in with the password")


def linking_with_proof(tenant):
    step("Linking with proof of control")
    address = f"bia-{int(time.time() * 1000):x}@example.com"
    asked = request("POST", f"{SERVER}/tenants/{tenant}/interaction/registration", {"email": address})
    check(asked.status == 202, f"{address} asks to register with a password")
    _, token = link_from_message(address, tenant)
    registered, done = from_the_link(tenant, "registration", token, PASSWORD)
    check(ended_signed_in(registered, done), f"{address} has an account with a password")
    user = who(registered, tenant)
    subject = f"subject-of-{address}"

    browser = Browser()
    answer = through_openid(browser, tenant, subject, address)
    waiting = answer.json().get("link") if answer.status == 200 else None
    check(rejected(answer) and waiting == {"provider": "development", "display_name": "Development provider"},
          "at the provider with her address: refused, and told that a link waits for her account")
    check(who(browser, tenant) is None, "nobody is signed in by the address alone")
    base = f"/tenants/{tenant}/interaction/sign-in/steps"
    browser.call("POST", f"{base}/identifier", {"identifier": address})
    proved = browser.call("POST", f"{base}/password", {"password": PASSWORD})
    check(completed(proved) and who(browser, tenant) == user,
          "in the same sign-in she signs in to her account with its password")
    again = Browser()
    check(completed(through_openid(again, tenant, subject, address)) and who(again, tenant) == user,
          "from then on the provider signs her in to her own account: linked")
    shown(f"user {user}")


def tenants_apart(tenant, other):
    step("Tenants apart")
    said = cli("tenant", "create", "--slug", other, "--name", "Globex")
    check(said.startswith(f"created {other} "), f"a second tenant, {other}")
    offered = request("GET", f"{SERVER}/tenants/{other}/interaction/sign-in/providers").json().get("providers", [])
    check(offered == [], f"{other} offers no provider")
    browser = Browser()
    browser.call("POST", f"/tenants/{other}/interaction/sign-in")
    chosen = browser.call("POST", f"/tenants/{other}/interaction/sign-in/providers/development")
    check(chosen.status == 404 and chosen.code == "federation.provider_not_found",
          f"the provider of {tenant} does not exist in {other}")


def gitlab_linkedin_and_facebook(tenant, suffix):
    step("GitLab, LinkedIn and Facebook")
    secret = [("HODOR_PROVIDER_CLIENT_SECRET", "development-client-secret")]
    for alias, kind, issuer in [
        ("gitlab", None, "http://provider:9400/gitlab"),
        ("linkedin", "linkedin", "http://provider:9400/linkedin/oauth"),
        ("facebook", "facebook", "http://provider:9400/facebook"),
    ]:
        kinded = ["--kind", kind] if kind else []
        said = cli("provider", "add", "--tenant", tenant, "--alias", alias, *kinded,
                   "--name", alias.capitalize(), "--issuer", issuer, "--client-id", "hodor",
                   environment=secret)
        check(said.startswith(f"created {alias} enabled {issuer} "),
              f"the command-line tool added {alias}, of the kind {kind or 'openid_connect'}")

    # A self-managed GitLab instance under a path, which vouches for the
    # address: the person is created, known by their number.
    number = str(int(suffix, 16))
    email = f"gil-{suffix}@example.com"
    sent, answer = through_shape(Browser(), tenant, "gitlab", number, email)
    check("code_challenge" in sent and "nonce" in sent, "GitLab is sent PKCE and a nonce")
    check(completed(answer), f"{email} signed in through GitLab under its path and was created")

    # LinkedIn: no PKCE, a token without a nonce, and an address it does not
    # vouch for creates nobody.
    browser = Browser()
    email = f"lia-{suffix}@example.com"
    sent, answer = through_shape(browser, tenant, "linkedin", f"li-{suffix}", email, vouched=False)
    check("code_challenge" not in sent, "LinkedIn is sent no PKCE")
    check(rejected(answer), "an address LinkedIn does not vouch for creates nobody")
    _, answer = through_shape(browser, tenant, "linkedin", f"li-{suffix}", email)
    check(completed(answer), f"{email} signed in through LinkedIn, whose token carries no nonce")
    lia = who(browser, tenant)

    # Facebook vouches for no address, and creates nobody: not even Lia,
    # whose address it gives, until she links it.
    facebook_id = str(10158392000000000 + int(suffix, 16) % 1000000)
    sent, answer = through_shape(Browser(), tenant, "facebook", facebook_id, email)
    check("nonce" not in sent and "code_challenge" not in sent and sent.get("scope") == "public_profile,email",
          "Facebook's login dialog is asked for public_profile and email")
    check(rejected(answer), "a person nobody linked to Facebook is refused, whatever address Facebook gives")
    _, linked = through_shape(browser, tenant, "facebook", facebook_id, email, link=True)
    check(linked.status == 200 and linked.json().get("status") == "linked",
          "Lia links Facebook from her account page")
    again = Browser()
    _, answer = through_shape(again, tenant, "facebook", facebook_id, email)
    check(completed(answer) and who(again, tenant) == lia,
          "Lia signs in through Facebook, known by her application-scoped identifier")


def a_directory(tenant):
    step("A directory")
    said = cli("provider", "add", "--tenant", tenant, "--alias", "directory", "--kind", "ldap",
               "--name", "Company directory", "--issuer", "ldap://directory:389",
               "--client-id", "cn=readonly,dc=example,dc=org", "--base", "ou=people,dc=example,dc=org",
               "--filter", "(uid={identifier})", "--trust-email",
               environment=[("HODOR_PROVIDER_CLIENT_SECRET", "readonly-password")])
    check(said.startswith("created directory enabled"), "the command-line tool added the directory")
    browser = Browser()
    browser.call("POST", f"/tenants/{tenant}/interaction/sign-in")
    wrong = browser.call("POST", f"/tenants/{tenant}/interaction/sign-in/providers/directory/password",
                         {"identifier": DORA[0], "password": "not her password"})
    check(rejected(wrong), "a wrong password at the directory is refused")
    right = browser.call("POST", f"/tenants/{tenant}/interaction/sign-in/providers/directory/password",
                         {"identifier": DORA[0], "password": DORA[1]})
    check(completed(right), f"{DORA[0]} signs in through the directory")


def a_saml_identity_provider(tenant):
    step("A SAML identity provider")
    certificate = SAML_CERTIFICATE.read_text()
    said = cli("provider", "add", "--tenant", tenant, "--alias", "corp", "--kind", "saml",
               "--name", "Development SAML provider", "--issuer", SAML_ENTITY_ID,
               "--sign-on-address", f"{SAML_PROVIDER}/sso", "--certificate", certificate, "--trust-email")
    check(said.startswith("created corp enabled"), "the command-line tool added the SAML identity provider")
    metadata = request("GET", f"{SERVER}/tenants/{tenant}/interaction/sign-in/providers/corp/saml/metadata")
    check(metadata.status == 200 and "entityID=" in metadata.text,
          "Hodor's metadata for it is at its address")
    browser = Browser()
    email = f"sam-{int(time.time() * 1000):x}@example.com"
    answer = through_saml(browser, tenant, f"saml-{email}", email)
    check(completed(answer), f"{email} signed in through the SAML identity provider")
    check(who(browser, tenant) is not None, "the server says who is signed in")


def a_tampered_response(tenant, administrator_email):
    step("A tampered response")
    email = f"mallory-{int(time.time() * 1000):x}@example.com"
    answer = through_saml(
        Browser(), tenant, f"saml-{email}", email,
        tamper=lambda xml: re.sub(r"(<saml:NameID[^>]*>)[^<]*", r"\1somebody-else", xml, count=1),
    )
    check(rejected(answer), "a response whose subject was changed after signing is refused")
    said = dict(line.split(" ", 1)
                for line in cli("admin", "bootstrap", "--tenant", tenant, "--email", administrator_email).splitlines())
    headers = {"Authorization": f"Bearer {said['token']}"}

    def refusal():
        items = request("GET", f"{SERVER}/tenants/{tenant}/api/v1/administration/audit-records?limit=200",
                        headers=headers).json().get("items", [])
        found = [item for item in items if item["action"] == "federation.sign_in_refused"
                 and item["details"].get("reason") == "digest"]
        return found or None

    found = until("the refusal in the audit log", refusal)
    check(bool(found), "the audit log says why: the digest of what was signed does not match")
    shown(f"{found[-1]['action']} reason {found[-1]['details']['reason']}")
    return headers


def verify_domain(tenant, domain, record):
    """Serve one temporary zone to the verifying CLI on the Compose network."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "Corefile").write_text("example.com:1053 {\n    file /zone/example.com\n}\n")
        (root / "example.com").write_text(
            "$ORIGIN example.com.\n"
            "@ 60 IN SOA ns.example.com. hostmaster.example.com. 1 7200 3600 1209600 60\n"
            "@ 60 IN NS ns.example.com.\n"
            "ns 60 IN A 192.0.2.53\n"
            f'{record["name"]}. 60 IN TXT "{record["value"]}"\n'
        )
        # The server runs as a non-root user. Both files contain public records.
        root.chmod(0o755)
        for path in root.iterdir():
            path.chmod(0o644)
        container = subprocess.check_output([
            *compose(), "run", "--rm", "--no-deps", "-d", "-T",
            "-v", f"{root}:/zone:ro", "domain-verification",
        ], text=True).strip()
        try:
            address = subprocess.check_output([
                "docker", "inspect", "--format",
                "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container,
            ], text=True).strip()
            check(bool(address), "the temporary DNS server joined the development network")
            result = cli("tenant", "verify-domain", "--slug", tenant, "--domain", domain,
                         "--dns-resolvers", f"{address}:1053")
            check(result == f"{domain} verified found", "the DNS record proves domain ownership")
        finally:
            subprocess.run(["docker", "stop", container], check=True, stdout=subprocess.DEVNULL)


def routing_is_scoped(tenant, other, headers, suffix):
    step("Routing is enforced only within the tenant that set the rule")
    base = f"{SERVER}/tenants/{tenant}/api/v1/administration"
    domain = f"staff-{suffix}.example.com"

    def add(path, body):
        answer = request("POST", base + path, body, headers)
        check(answer.status == 201, f"create {path} in {tenant} (HTTP {answer.status})")
        return answer.json()

    def route(slug, address):
        browser = Browser()
        browser.call("POST", f"/tenants/{slug}/interaction/sign-in")
        answer = browser.call("POST", f"/tenants/{slug}/interaction/sign-in/route", {"address": address})
        check(answer.status == 200, f"read the route in {slug}")
        return answer.json()

    claim = add("/domains", {"name": domain})
    check(claim["status"] == "unverified" and claim["record"]["name"] == f"_hodor-challenge.{domain}",
          "a domain claim alone proves no ownership")
    add("/routing-rules", {"name": "Staff", "domains": [domain], "providers": ["development"]})
    before = route(tenant, f"ana@{domain}")
    check(not before["routed"] and before["own_ways"], "an unverified domain cannot divert a sign-in")
    verify_domain(tenant, domain, claim["record"])
    after = route(tenant, f"ana@{domain}")
    check(after["routed"] and not after["own_ways"]
          and [provider["alias"] for provider in after["providers"]] == ["development"],
          "the tenant offers only its designated provider")
    check(after == route(tenant, f"another@{domain}"), "the rule is independent of the local address")
    elsewhere = route(other, f"ana@{domain}")
    check(not elsewhere["routed"] and elsewhere["own_ways"] and not elsewhere["providers"],
          "the same address is not routed in a different tenant")


def main():
    suffix = format(int(time.time()), "x")
    tenant, other = f"initech-{suffix}", f"umbrella-{suffix}"
    subject, email = f"subject-{suffix}", f"bia-{suffix}@example.com"

    a_provider(tenant)
    user = the_first_sign_in(tenant, subject, email)
    the_second_sign_in(tenant, subject, email, user)
    no_takeover(tenant)
    linking_with_proof(tenant)
    tenants_apart(tenant, other)
    gitlab_linkedin_and_facebook(tenant, suffix)
    a_directory(tenant)
    a_saml_identity_provider(tenant)
    headers = a_tampered_response(tenant, email)
    routing_is_scoped(tenant, other, headers, suffix)

    print("\nThe demonstration passed.\n")
    print(f"   The sign-in page of the tenant   {SERVER}/tenants/{tenant}/account/sign-in")
    print(f"   The messages that were sent      {MAIL}")


if __name__ == "__main__":
    # Each line is written as it is said, so that a log shows the steps in order.
    sys.stdout.reconfigure(line_buffering=True)
    try:
        main()
    except Failed as failure:
        print(f"\nThe demonstration stopped: {failure}", file=sys.stderr)
        sys.exit(1)
