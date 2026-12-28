#!/usr/bin/env python3
"""The demonstration of Milestone 16: sign-out and session state through the
browser.

Runs against the development stack and does what an administrator, three
applications and a person would do: the administrator turns session
management on; Travel names a front-channel logout address, Notes watches
the session, Payroll is told through the back channel; the person signs in
to all three and signs out at Notes, after which Hodor's signed-out page is
given Travel's address to load in a frame, with the tenant as `iss` and the
`sid` of Travel's ID token, Notes' iframe would answer `changed`, and Payroll
receives a logout token; her next session, ended by her administrator,
reaches Payroll through the back channel and nobody through the browser;
and nothing of it is anything at another tenant. Every answer is checked;
the first one that is not what it should be stops the demonstration with a
non-zero exit status.

    docker compose -f deploy/docker/compose.yaml up --build --wait
    python3 deploy/demo/sign_out_through_the_browser.py

It needs Python 3 and Docker, and nothing outside the standard library. The
applications are played by the script, as in the demonstration of
Milestone 4: they register redirect addresses nobody listens on, and read
where the browser is sent. What Hodor's signed-out page and Notes' iframe
would do in a browser, the script does from what Hodor gives them. See
docs/operations/quick-start.md.
"""

import hashlib
import json
import secrets
import sys
import time
import urllib.parse

from demo import SERVER, Failed, check, cli, request, shown, step, until
from external_identities import post_form
from strong_authentication import decode, encode, sha256
from what_was_left_out import (BACKCHANNEL_LOGOUT_EVENT, RECEIVER, RECEIVER_INSIDE, SectorApplication, a_person,
                               bootstrap, received, receiver_answers, signed_in)

BROWSER_STATE_COOKIE = "__Secure-hodor_browser_state"
SIGNED_OUT_COOKIE = "__Secure-hodor_signed_out"


# ---------------------------------------------------------------------------
# What the applications, the iframe and the signed-out page read
# ---------------------------------------------------------------------------

def answer_at(answer, redirect_uri):
    """The parameters of the query the browser was sent back to `redirect_uri` with."""
    location = answer.headers.get("Location", "")
    check(answer.status in (302, 303) and location.startswith(redirect_uri + "?"),
          "the browser was sent back to the application" + ("" if location else f" (answered {answer.status})"))
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(location).query))


class BrowserApplication(SectorApplication):
    """An application of the tenant that keeps the answer it was sent back
    with, `session_state` among it."""

    def ask(self, browser, **extra):
        verifier = encode(secrets.token_bytes(32))
        parameters = {
            "response_type": "code", "client_id": self.client_id, "redirect_uri": self.redirect_uri,
            "scope": "openid", "state": encode(secrets.token_bytes(12)), "nonce": encode(secrets.token_bytes(12)),
            "code_challenge": encode(sha256(verifier.encode())), "code_challenge_method": "S256", **extra,
        }
        answer = browser.call("GET", f"/tenants/{self.tenant}/oauth2/authorize?" + urllib.parse.urlencode(parameters))
        back = answer_at(answer, self.redirect_uri)
        check(back.get("state") == parameters["state"], f"{self.name} gets its state back")
        return back, parameters, verifier

    def signed_in_answered(self, browser):
        """Signs the browser's person in to the application: the answer it
        was sent back with, and the claims of the ID token it redeemed."""
        back, parameters, verifier = self.ask(browser)
        check("code" in back, f"{self.name} gets a code at once: the session is enough and the application is "
              "the tenant's own")
        answer = post_form(f"{SERVER}/tenants/{self.tenant}/oauth2/token",
                           {"grant_type": "authorization_code", "code": back["code"],
                            "redirect_uri": self.redirect_uri, "code_verifier": verifier}, self.basic())
        check(answer.status == 200, f"{self.name} redeems the code (answered {answer.status})")
        tokens = answer.json()
        identity = self.checked(tokens["id_token"], f"the ID token of {self.name}")
        check(identity.get("nonce") == parameters["nonce"] and identity.get("sid"),
              f"the ID token is for {self.name}, with its nonce and the session's sid")
        return back, tokens, identity

    @property
    def origin(self):
        parts = urllib.parse.urlsplit(self.redirect_uri)
        return f"{parts.scheme}://{parts.netloc}"


def iframe_answer(application, session_state, browser):
    """What the tenant's `check_session_iframe` answers `application` for
    `session_state`, from the browser state the browser holds: the SHA-256 of
    the client, its origin, the browser state and the salt, joined by
    spaces, against what the application was given."""
    salt = session_state.rsplit(".", 1)[1]
    state = browser.cookies.get(BROWSER_STATE_COOKIE, "")
    computed = hashlib.sha256(f"{application.client_id} {application.origin} {state} {salt}".encode()).hexdigest()
    return "unchanged" if f"{computed}.{salt}" == session_state else "changed"


def origin_registered(tenant, application, origin):
    answer = request("GET", f"{SERVER}/tenants/{tenant}/oauth2/check-session/origin?"
                     + urllib.parse.urlencode({"client_id": application.client_id, "origin": origin}))
    check(answer.status == 200, f"the iframe's question about {origin} is answered (answered {answer.status})")
    return answer.json().get("registered")


def signed_out_frames(tenant, browser):
    """The frames the tenant's signed-out page is given for the browser, and
    the sites its policy lets it frame."""
    page = browser.call("GET", f"/tenants/{tenant}/account/signed-out")
    check(page.status == 200, f"the signed-out page of {tenant} is served (answered {page.status})")
    policy = page.headers.get("Content-Security-Policy", "")
    frame_src = next((part.strip()[len("frame-src "):] for part in policy.split(";")
                      if part.strip().startswith("frame-src ")), None)
    listed = browser.call("GET", f"/tenants/{tenant}/interaction/signed-out")
    check(listed.status == 200, f"the signed-out route of {tenant} answers (answered {listed.status})")
    return listed.json().get("frames", []), frame_src


def logout_tokens(application):
    return received(f"/{application.tenant}/{application.name.lower()}")


def a_new_logout_token(application, before, identity):
    """Waits for a logout token for `application` beyond the `before` first
    ones, checks it, and answers its claims."""
    deliveries = until(f"a logout token for {application.name}",
                       lambda: logout_tokens(application)[before:] or None)
    token = urllib.parse.parse_qs(deliveries[0]["body"])["logout_token"][0]
    check(json.loads(decode(token.split(".")[0])).get("typ") == "logout+jwt", "its type is logout+jwt")
    claims = application.checked(token, f"the logout token of {application.name}")
    check(BACKCHANNEL_LOGOUT_EVENT in claims.get("events", {}) and claims.get("sid") == identity["sid"],
          f"it tells {application.name} that the session of its ID token ended")
    return claims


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
    admin = administrators[0]
    return admin, a_person(admin, ana, "Ana Lima")


def session_management_turned_on(admin):
    step("The administrator turns session management on")
    tenant = admin.tenant
    said = request("GET", f"{SERVER}/tenants/{tenant}/.well-known/openid-configuration").json()
    check("check_session_iframe" not in said, "discovery names no iframe while the tenant has not turned it on")
    check(request("GET", f"{SERVER}/tenants/{tenant}/oauth2/check-session").status == 404, "and the iframe answers 404")
    policy = admin.call("PUT", "/session-management", {"enabled": True})
    check(policy.get("enabled") is True, "the tenant's session management policy is on")
    said = request("GET", f"{SERVER}/tenants/{tenant}/.well-known/openid-configuration").json()
    shown(f"check_session_iframe: {said.get('check_session_iframe')}")
    check(said.get("check_session_iframe") == f"{SERVER}/tenants/{tenant}/oauth2/check-session",
          "discovery now names the iframe")
    check(said.get("frontchannel_logout_supported") is True and said.get("frontchannel_logout_session_supported") is True,
          "and says front-channel logout, with iss and sid")
    iframe = request("GET", f"{SERVER}/tenants/{tenant}/oauth2/check-session")
    check(iframe.status == 200 and "X-Frame-Options" not in iframe.headers
          and "frame-ancestors https:" in iframe.headers.get("Content-Security-Policy", ""),
          "the iframe is served, framable by any site over HTTPS")


def three_applications(admin, suffix):
    step("Three applications")
    made = []
    for name in ["Travel", "Notes", "Payroll"]:
        host = f"{name.lower()}-{suffix}.example.com"
        settings = {
            "Travel": {"frontchannel_logout_uri": f"https://{host}/frontchannel-logout",
                       "frontchannel_logout_session_required": True},
            "Notes": {},
            "Payroll": {"backchannel_logout_uri": f"{RECEIVER_INSIDE}/{admin.tenant}/payroll",
                        "backchannel_logout_session_required": True},
        }[name]
        application = admin.call("POST", "/applications", {"name": name, "first_party": True})
        client = admin.call("POST", f"/applications/{application['id']}/clients", {
            "name": f"{name} web", "type": "confidential", "grant_types": ["authorization_code"],
            "redirect_uris": [f"https://{host}/callback"], "allowed_scopes": ["openid"], **settings})
        made.append(BrowserApplication(admin.tenant, name, client["id"], client["client_secret"],
                                       f"https://{host}/callback"))
        if name == "Travel":
            check(client.get("frontchannel_logout_uri") == f"https://{host}/frontchannel-logout"
                  and client.get("frontchannel_logout_session_required") is True,
                  "Travel names a front-channel logout address on its own site, and wants iss and sid")
        elif name == "Payroll":
            check(client.get("backchannel_logout_uri", "").startswith(RECEIVER_INSIDE),
                  "Payroll is told at the stack's receiver through the back channel")
    return made


def signed_in_to_all(tenant, address, applications):
    browser = signed_in(tenant, address)
    identities = {}
    answers = {}
    for application in applications:
        answers[application.name], tokens, identities[application.name] = application.signed_in_answered(browser)
        identities[application.name]["id_token"] = tokens["id_token"]
    sids = {identity["sid"] for identity in identities.values()}
    check(len(sids) == 1, "each ID token names the same session by its sid")
    return browser, answers, identities


def signed_in_to_three(tenant, address, travel, notes, payroll):
    step("Ana signs in to all three")
    browser, answers, identities = signed_in_to_all(tenant, address, [travel, notes, payroll])
    session_state = answers["Notes"].get("session_state", "")
    shown(f"Notes was answered session_state {session_state}")
    check(BROWSER_STATE_COOKIE in browser.cookies, "the browser holds the tenant's browser state")
    check(iframe_answer(notes, session_state, browser) == "unchanged",
          "Notes' iframe, given its session_state, answers unchanged")
    check(origin_registered(tenant, notes, notes.origin) is True, "Hodor's iframe says Notes' origin is Notes'")
    check(origin_registered(tenant, notes, travel.origin) is False, "and that Travel's is not")
    return browser, answers, identities


def signed_out_at_notes(tenant, travel, notes, payroll, browser, answers, identities):
    step("She signs out at Notes")
    payroll_before = len(logout_tokens(payroll))
    hint = identities["Notes"]["id_token"]
    ended = browser.call("GET", f"/tenants/{tenant}/oauth2/logout?" + urllib.parse.urlencode({"id_token_hint": hint}))
    location = ended.headers.get("Location", "")
    shown(f"the end-session endpoint sends the browser to {location}")
    check(ended.status in (302, 303) and location == f"/tenants/{tenant}/account/signed-out?continue=logout",
          "her session ends at once, and Hodor sends the browser to its signed-out page")
    check(browser.call("GET", f"/tenants/{tenant}/interaction/session").status != 200, "her session has ended")
    frames, frame_src = signed_out_frames(tenant, browser)
    shown(f"frame-src {frame_src}; frames {frames}")
    check(frame_src == travel.origin, "the page's policy lets it frame Travel's site, and no other")
    check(len(frames) == 1, "it is given one frame, none for Notes or Payroll, which named no such address")
    address, _, query = frames[0].partition("?")
    parameters = dict(urllib.parse.parse_qsl(query))
    check(address == f"{travel.origin}/frontchannel-logout"
          and parameters.get("iss") == identities["Travel"]["iss"]
          and parameters.get("sid") == identities["Travel"]["sid"],
          "the frame is Travel's address, with the tenant as iss and the sid of Travel's ID token")
    check(BROWSER_STATE_COOKIE not in browser.cookies, "the browser state is gone from the browser")
    check(iframe_answer(notes, answers["Notes"]["session_state"], browser) == "changed",
          "so Notes' iframe answers changed")
    claims = a_new_logout_token(payroll, payroll_before, identities["Payroll"])
    shown(f"Payroll got a logout token for sid {claims.get('sid')}")


def ended_by_the_administrator(admin, tenant, address, person, travel, notes, payroll):
    step("An administrator ends her next session")
    browser, answers, identities = signed_in_to_all(tenant, address, [travel, notes, payroll])
    payroll_before = len(logout_tokens(payroll))
    sessions = admin.call("GET", f"/users/{person}/sessions")["items"]
    session = max(sessions, key=lambda session: session["started_at"])["session_id"]
    admin.call("DELETE", f"/sessions/{session}")
    check(browser.call("GET", f"/tenants/{tenant}/interaction/session").status != 200,
          "her administrator ended the session from the administration interface")
    claims = a_new_logout_token(payroll, payroll_before, identities["Payroll"])
    shown(f"Payroll got a logout token for sid {claims.get('sid')}")
    frames, _ = signed_out_frames(tenant, browser)
    check(frames == [], "the browser is given no frame: Hodor never saw it, so Travel is told nothing")
    check(iframe_answer(notes, answers["Notes"]["session_state"], browser) == "unchanged",
          "Notes' iframe still answers unchanged: nothing reached the browser")
    back, _, _ = notes.ask(browser, prompt="none")
    shown(f"Notes asks with prompt=none and is answered {back.get('error')}")
    check(back.get("error") == "login_required" and back.get("session_state"),
          "until Notes asks Hodor, and is told login_required with a new session_state")
    check(BROWSER_STATE_COOKIE not in browser.cookies and iframe_answer(notes, back["session_state"], browser)
          == "unchanged", "made with no browser state: Hodor forgot the browser's when it saw the session had ended")


def tenants_apart(other, notes, browser):
    """`browser` holds what the first tenant's sign-out gave it."""
    check(SIGNED_OUT_COOKIE in browser.cookies, "the browser still holds the handle of its sign-out at the first tenant")
    step("Nothing of one tenant's sign-outs is anything at another")
    said = request("GET", f"{SERVER}/tenants/{other}/.well-known/openid-configuration").json()
    check("check_session_iframe" not in said, f"{other}, whose session management is off, names no iframe")
    for path in ["/oauth2/check-session", "/oauth2/check-session/origin?"
                 + urllib.parse.urlencode({"client_id": notes.client_id, "origin": notes.origin})]:
        check(request("GET", f"{SERVER}/tenants/{other}{path}").status == 404, f"{other} answers 404 at {path.split('?')[0]}")
    frames, frame_src = signed_out_frames(other, browser)
    check(frames == [] and frame_src is None, f"{other}'s signed-out route gives the browser no frame of the first's")


def main():
    sys.stdout.reconfigure(line_buffering=True)
    suffix = format(int(time.time() * 1000), "x")
    tenant, other = f"acme-{suffix}", f"globex-{suffix}"
    ana = f"ana-{suffix}@example.com"
    try:
        check(receiver_answers(), f"the stack's receiver answers at {RECEIVER}")
        admin, person = two_tenants_and_a_person(tenant, other, suffix, ana)
        session_management_turned_on(admin)
        travel, notes, payroll = three_applications(admin, suffix)
        browser, answers, identities = signed_in_to_three(tenant, ana, travel, notes, payroll)
        signed_out_at_notes(tenant, travel, notes, payroll, browser, answers, identities)
        ended_by_the_administrator(admin, tenant, ana, person, travel, notes, payroll)
        tenants_apart(other, notes, browser)
    except Failed as failure:
        print(f"\nThe demonstration stopped: {failure}", file=sys.stderr)
        sys.exit(1)
    print("\nThe demonstration of Milestone 16 passed.")


if __name__ == "__main__":
    main()
