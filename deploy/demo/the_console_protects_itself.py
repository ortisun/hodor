#!/usr/bin/env python3
"""The demonstration of Milestone 22: the console protects itself.

Runs against the development stack and does what an operator, an
administrator in the console, two break-glass accounts, a platform
administrator and a tenant's security team would do. The console's own
session ends after its idle limit while the person's account pages still
answer, and starts again after a step-up; a tenant requires a passkey of its
administrators; revoking a signing key, an action of level 2, asks for a
recent sign-in with that passkey. Two break-glass accounts are marked and
one is used: the security posture's score falls, and the alerts arrive by
email, at a webhook endpoint and in a syslog receiver. A support grant reads
only within its scope and its time, a finding is accepted for a week, and
the tenant's audit log reaches the syslog receiver in order, holds its place
while the receiver is down, and catches up when it is back. Every answer is
checked; the first one that is not what it should be stops the
demonstration with a non-zero exit status.

    docker compose -f deploy/docker/compose.yaml up --build --wait
    python3 deploy/demo/the_console_protects_itself.py

It needs Python 3 and Docker, and nothing outside the standard library. The
console's idle limit is fifteen minutes, a recent sign-in five, and a
support grant at least a quarter of an hour: the script moves those times
into the past in the stack's database, standing in for the wait. The
passkey is the software authenticator of the demonstration of Milestone 4.
See docs/operations/quick-start.md.
"""

import json
import os
import subprocess
import sys
import time
import urllib.parse
import uuid
from pathlib import Path

from administration_interface import bootstrap, sql
from demo import MAIL, SERVER, Browser, Failed, check, cli, compose, request, shown, step, until
from strong_authentication import Passkey
from what_was_left_out import PASSWORD, RECEIVER_INSIDE, a_person, received, signed_in
from workloads import signed_with

# Where this machine reads what the stack's syslog receiver got, and where
# Hodor reaches it.
SYSLOG_RECEIVER = os.environ.get("HODOR_SYSLOG_RECEIVER_URL", "http://localhost:9700")
SYSLOG_INSIDE = "syslog-receiver:6514"
AUTHORITY = Path(__file__).resolve().parent.parent / "dev-syslog-receiver" / "certificate-authority.pem"


# ---------------------------------------------------------------------------
# The console, as Ana's browser uses it
# ---------------------------------------------------------------------------

class Console:
    """Ana's browser, calling the console interface as the admin console does."""

    def __init__(self, tenant, browser):
        self.tenant = tenant
        self.browser = browser
        self.passkey = None

    def raw(self, method, path, body=None):
        return self.browser.call(method, f"/tenants/{self.tenant}/console/api{path}", body)

    def me(self):
        """`GET /me`, which also gives the browser its session's CSRF token."""
        answer = self.raw("GET", "/me")
        if answer.status != 200:
            raise Failed(f"GET /me answered {answer.status}: {answer.text}")
        return answer.json()

    def step_up(self):
        """Proves who Ana is again, as the console's dialog does: each step
        the step-up asks for, then `GET /me` for the new CSRF token. Answers
        the steps asked."""
        answer = self.raw("POST", "/step-up")
        if answer.status not in (200, 201):
            raise Failed(f"the step-up could not start: {answer.status} {answer.text}")
        steps = []
        base = f"/tenants/{self.tenant}/interaction/sign-in/steps"
        while answer.json().get("status") == "pending":
            kind = answer.json()["step"]
            steps.append(kind)
            if kind == "password":
                answer = self.browser.call("POST", f"{base}/password", {"password": PASSWORD})
            elif kind == "webauthn" and self.passkey:
                options = self.browser.call("POST", f"{base}/webauthn/options")
                answer = self.browser.call("POST", f"{base}/webauthn", self.passkey.answer(options.json()["public_key"]))
            else:
                raise Failed(f"the step-up asked for {kind}, which the script cannot give")
        if answer.json().get("status") != "completed":
            raise Failed(f"the step-up did not complete: {answer.text}")
        self.me()
        return steps

    def call(self, method, path, body=None, expected=(200, 201, 204)):
        """A request as the console sends it: when the console interface asks
        Ana to prove who she is, the console does the step-up and sends the
        request again."""
        answer = self.raw(method, path, body)
        if answer.code in ("console.step_up_required", "console.reauthentication_required"):
            self.step_up()
            answer = self.raw(method, path, body)
        if answer.status not in expected:
            raise Failed(f"{method} {path} answered {answer.status} in the console: {answer.text}")
        return answer.json() if answer.text else {}


def in_tenant(tenant, statement):
    """Runs `statement` in the stack's database, in the tenant's scope, as
    the schema's owner: no operation moves a time into the past."""
    sql(f"""BEGIN;
SELECT set_config('app.tenant_id', tenant_id::text, true) FROM platform.tenant_directory WHERE slug = '{tenant}';
{statement}
COMMIT;""")


def sign_in_moved_back(tenant, person, minutes, console_too=False):
    """Moves the person's sign-ins, and with `console_too` their
    administrator sessions, `minutes` into the past."""
    shift = f"interval '{minutes} minutes'"
    statement = (f"UPDATE session.session SET signed_in_at = signed_in_at - {shift}, started_at = started_at - {shift} "
                 f"WHERE user_id = '{person}' AND revoked_at IS NULL;")
    if console_too:
        statement += (f"\nUPDATE session.administrator_session SET started_at = started_at - {shift}, "
                      f"last_activity_at = last_activity_at - {shift}, absolute_expires_at = absolute_expires_at - {shift} "
                      f"WHERE user_id = '{person}';")
    in_tenant(tenant, statement)


# ---------------------------------------------------------------------------
# The tenant's security team: its mailbox, its endpoint, its receiver
# ---------------------------------------------------------------------------

def subjects(address):
    query = urllib.parse.quote(f'to:"{address}"')
    return [summary.get("Subject", "") for summary in
            request("GET", f"{MAIL}/api/v1/search?query={query}").json().get("messages", [])]


def alert_mails(address, sentence, count=1):
    """Waits until `address` received `count` alerts saying `sentence`."""
    def arrived():
        found = [subject for subject in subjects(address) if subject.endswith(f": {sentence}")]
        return found if len(found) >= count else None

    return until(f"the alert by email: {sentence}", arrived)


def alert_deliveries(path, secret, alert, count=1):
    """Waits until the endpoint at `path` received `count` deliveries of
    `alert`, each checked against the endpoint's secret."""
    def arrived():
        found = [delivery for delivery in received(path)
                 if json.loads(delivery["body"]).get("data", {}).get("alert") == alert]
        return found if len(found) >= count else None

    found = until(f"the alert by webhook: {alert}", arrived)
    return found, all(signed_with(delivery, secret) for delivery in found)


def in_the_syslog_receiver(tenant_id):
    answer = request("GET", f"{SYSLOG_RECEIVER}/received?" + urllib.parse.urlencode({"tenant_id": tenant_id}))
    if answer.status != 200:
        raise Failed(f"the syslog receiver at {SYSLOG_RECEIVER} answered {answer.status}")
    return answer.json()["items"]


def syslog_receiver(action):
    """Stops or starts the stack's syslog receiver."""
    done = subprocess.run([*compose(), action, "syslog-receiver"], capture_output=True, text=True, check=False)
    check(done.returncode == 0, f"the syslog receiver was told to {action}"
          + ("" if done.returncode == 0 else f": {done.stderr.strip()}"))


def syslog_receiver_answers():
    try:
        return request("GET", f"{SYSLOG_RECEIVER}/health").status == 200
    except Exception:  # noqa: BLE001 - not answering yet is what is waited for
        return False


def json_lines(path, secret):
    """The sequences the JSON lines stream at `path` delivered, in the order
    they came, and whether every batch was signed with `secret`."""
    sequences, signed = [], True
    for delivery in received(path):
        signed = signed and signed_with(delivery, secret)
        sequences += [json.loads(line)["sequence"] for line in delivery["body"].splitlines() if line]
    return sequences, signed


# ---------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------

def two_tenants(tenant, other, suffix):
    step("Two tenants, their operators, and the tenant's security team")
    ids = {}
    for slug, name in [(tenant, "Acme"), (other, "Globex")]:
        said = cli("tenant", "create", "--slug", slug, "--name", name)
        check(said.startswith(f"created {slug} "), f"the command-line tool created {slug}")
        ids[slug] = said.split()[2]
        cli("keys", "rotate", "--tenant", slug)
    operator, operator_id = bootstrap(tenant, f"operator-{suffix}@example.com")
    other_operator, _ = bootstrap(other, f"operator-{suffix}@example.org")

    contact = f"security-{suffix}@example.com"
    chosen = operator.call("PUT", "/alerts", {"security_contacts": [contact], "turned_off": []})
    check(chosen["security_contacts"] == [contact] and all(alert["on"] for alert in chosen["alerts"]),
          f"the tenant's security contact is {contact}, and every alert is on")
    path = f"/alerts/{tenant}"
    made = operator.call("POST", "/webhook-endpoints", {
        "url": f"{RECEIVER_INSIDE}{path}", "description": "Security team", "event_types": ["webhooks.alert_raised"]})
    check(made["secret"].startswith("whsec_"), "an endpoint at the stack's receiver of webhooks takes webhooks.alert_raised")
    team = {"contact": contact, "path": path, "secret": made["secret"]}

    syslog = operator.call("POST", "/audit-streams", {
        "format": "syslog", "address": SYSLOG_INSIDE, "description": "Security event management system",
        "certificate_authority": AUTHORITY.read_text()})["audit_stream"]
    check(syslog["status"] == "delivering" and syslog["certificate_authority"],
          f"the audit log streams to {SYSLOG_INSIDE} over TLS, trusting the receiver's authority alone, "
          f"from after record {syslog['place']}")
    lines_path = f"/streams/{tenant}"
    lines = operator.call("POST", "/audit-streams", {
        "format": "json_lines", "address": f"{RECEIVER_INSIDE}{lines_path}", "description": "Archive"})
    check(lines["secret"].startswith("whsec_"),
          "and as JSON lines to the receiver of webhooks, signed with a secret shown once")
    team["syslog"] = syslog
    team["lines"] = {"stream": lines["audit_stream"], "path": lines_path, "secret": lines["secret"]}
    return operator, operator_id, other_operator, ids, team


def an_administrator_in_the_console(operator, team, suffix):
    step("An administrator in the console")
    address = f"ana-{suffix}@example.com"
    ana = a_person(operator, address, "Ana Lima")
    _, made = bootstrap(operator.tenant, address)
    check(made == ana, "hodor-cli admin bootstrap makes Ana an administrator")
    alert_mails(team["contact"], "a role of the administration interface was given")
    check(True, "the alert administrator_role_given reached the security contact by email")
    _, signed = alert_deliveries(team["path"], team["secret"], "administrator_role_given")
    check(signed, "and the endpoint, signed with its secret")
    console = Console(operator.tenant, signed_in(operator.tenant, address))
    me = console.me()
    session = me["console_session"]
    check("tenant_administrator" in me["roles"] and session["state"] == "active"
          and session["idle_timeout_seconds"] == 900,
          f"the console's GET /me: an administrator session active until {session['until']}, "
          "for 15 minutes without a request")
    check(console.raw("GET", "/users").status == 200, "the console reads the tenant's people")
    return ana, address, console


def the_idle_limit(console, ana):
    step("The console's idle limit")
    tenant = console.tenant
    sign_in_moved_back(tenant, ana, 16, console_too=True)
    shown("the script moves Ana's sign-in and her administrator session 16 minutes into the past")
    idle = console.raw("GET", "/users")
    check(idle.status == 401 and idle.code == "console.reauthentication_required",
          "the console is refused: 401 console.reauthentication_required")
    check(console.me()["console_session"]["state"] == "reauthentication_required", "and GET /me says so")
    own = console.browser.call("GET", f"/tenants/{tenant}/interaction/session")
    listed = console.browser.call("GET", f"/tenants/{tenant}/interaction/sessions")
    check(own.status == 200 and own.json().get("user_id") == ana and listed.status == 200,
          "while her account pages still answer her session")
    steps = console.step_up()
    check(steps == ["password"], "a step-up in the console asks her password")
    session = console.me()["console_session"]
    check(session["state"] == "active" and console.raw("GET", "/users").status == 200,
          f"and a new administrator session started at {session['started_at']}: the console answers again")
    console.call("PUT", "/administrator-sessions", {"idle_minutes": 5, "phishing_resistant_required": False})
    check(console.me()["console_session"]["idle_timeout_seconds"] == 300,
          "the tenant's idle limit is now 5 minutes, which GET /me says")


def a_passkey_required(console):
    step("A passkey the tenant requires")
    tenant = console.tenant
    console.call("PUT", "/administrator-sessions", {"idle_minutes": 5, "phishing_resistant_required": True})
    check(True, "Ana turns on the rule that administrators sign in with a security key or a passkey")
    check(console.me()["console_session"]["state"] == "enrollment_required",
          "having neither, GET /me answers enrollment_required")
    refused = console.raw("GET", "/users")
    check(refused.status == 403 and refused.code == "console.enrollment_required",
          "and the console is refused: 403 console.enrollment_required")
    unreachable = console.raw("POST", "/step-up")
    check(unreachable.status == 409 and unreachable.code == "console.step_up_unreachable",
          "no step-up can reach the rule without one: 409 console.step_up_unreachable")
    console.me()
    passkey = Passkey(SERVER)
    begun = console.browser.call("POST", f"/tenants/{tenant}/interaction/webauthn/registrations", {"passkey": True})
    check(begun.status == 201, "on her account's security routes, she begins registering a passkey")
    finished = console.browser.call(
        "POST", f"/tenants/{tenant}/interaction/webauthn/registrations/{begun.json()['registration_id']}",
        passkey.register(begun.json()["public_key"]))
    check(finished.status == 201, "and registers it")
    console.passkey = passkey
    session = console.me()["console_session"]
    check(session["state"] == "reauthentication_required" and session.get("assurance") == "phishing_resistant",
          "the console now asks her to prove who she is with it: reauthentication_required, phishing_resistant")
    steps = console.step_up()
    check(steps == ["password", "webauthn"], "the step-up asks her password, then her passkey")
    check(console.me()["console_session"]["state"] == "active" and console.raw("GET", "/users").status == 200,
          "and the console answers again")


def a_key_revoked(console, operator, ana, team):
    step("A key revoked after a recent sign-in")
    activated = operator.call("POST", "/keys/sig:rotate")
    replaced = next(version for version in operator.call("GET", "/keys/sig")["items"]
                    if version["id"] != activated["id"] and version["state"] == "retiring")
    check(True, f"the operator rotates the signing key: {activated['id']} signs, {replaced['id']} is replaced")
    sign_in_moved_back(console.tenant, ana, 6)
    shown("the script moves Ana's sign-in 6 minutes into the past")
    path = f"/keys/sig/versions/{replaced['id']}:revoke"
    body = {"reason": "Replaced, and no longer trusted"}
    refused = console.raw("POST", path, body)
    check(refused.status == 401 and refused.code == "console.step_up_required" and refused.json().get("max_age") == 300,
          "revoking it in the console, an action of level 2, is refused: 401 console.step_up_required, max_age 300")
    steps = console.step_up()
    check(steps == ["password", "webauthn"], "the console asks for her password and her passkey first")
    revoked = console.raw("POST", path, body)
    check(revoked.status == 200 and revoked.json()["state"] == "revoked", "then the version is revoked")
    alert_mails(team["contact"], "a key was revoked")
    check(True, "the alert key_revoked reached the security contact")


def findings(admin_or_console, check_name):
    items = admin_or_console.call("GET", "/posture/findings")["items"]
    return [finding for finding in items if finding["check"] == check_name]


def break_glass(console, operator, team, ids, suffix):
    step("Two break-glass accounts")
    tenant = console.tenant
    accounts = {}
    for name in ("Bea", "Bruno"):
        address = f"{name.lower()}-{suffix}@example.com"
        accounts[name] = (a_person(operator, address, f"{name} Emergency"), address)
    before = operator.call("GET", "/posture")
    check(findings(operator, "fewer_than_two_break_glass_accounts"),
          f"the posture's score is {before['score']}, and it names the tenant: fewer_than_two_break_glass_accounts")
    for name, (person, _) in accounts.items():
        marked = console.call("PUT", f"/users/{person}/break-glass", {"reason": "Sealed in the safe of the security office"})
        check(marked["uses"] == 0, f"Ana marks {name} as a break-glass account in the console")
    marked = operator.call("GET", "/posture")
    check(not findings(operator, "fewer_than_two_break_glass_accounts") and marked["score"] == before["score"] + 20,
          f"the finding goes, and the score rises to {marked['score']}")

    step("A break-glass account used")
    bea, bea_address = accounts["Bea"]
    signed_in(tenant, bea_address)
    listed = {item["user_id"]: item for item in operator.call("GET", "/break-glass-accounts")["items"]}
    check(listed[bea]["uses"] == 1 and listed[accounts["Bruno"][0]]["uses"] == 0, "Bea's mark counts one use")
    used = operator.call("GET", "/posture")
    found = findings(operator, "break_glass_account_used")
    check(len(found) == 1 and found[0]["severity"] == "high" and found[0]["object"]["id"] == bea,
          "the posture's break_glass_account_used, of severity high, names her")
    check(used["score"] == marked["score"] - 20, f"and the score falls to {used['score']}")
    alert_mails(team["contact"], "a break-glass account was used")
    alert_mails(team["contact"], "a check of the security posture started failing")
    check(True, "the alerts break_glass_account_used and posture_worsened reached the security contact by email")
    for alert in ("break_glass_account_used", "posture_worsened"):
        _, signed = alert_deliveries(team["path"], team["secret"], alert)
        check(signed, f"{alert} reached the endpoint, signed with its secret")

    def in_syslog():
        records = [item["record"] for item in in_the_syslog_receiver(ids[tenant])]
        alerts = [record["details"].get("alert") for record in records if record and record["action"] == "webhooks.alert_raised"]
        return alerts if {"break_glass_account_used", "posture_worsened"} <= set(alerts) else None

    until("the alerts in the syslog receiver", in_syslog)
    check(True, "and the syslog receiver holds both, as webhooks.alert_raised records of the audit log")
    return used["score"]


def through_grant(platform, tenant, grant, method, path):
    headers = {**platform.headers, "Hodor-Support-Grant": grant}
    return request(method, f"{SERVER}/tenants/{tenant}/api/v1/administration{path}", None, headers)


def a_support_grant(console, operator, ana, other, suffix):
    step("A support grant")
    tenant = console.tenant
    platform, _ = bootstrap("system", f"platform-{suffix}@example.com")
    alone = request("GET", f"{SERVER}/tenants/{tenant}/api/v1/administration/users", None, platform.headers)
    check(alone.status == 401 and alone.code == "admin.not_authenticated",
          "a platform administrator's token is not authenticated at the tenant")
    nothing = through_grant(platform, tenant, str(uuid.uuid4()), "GET", "/users")
    check(nothing.status == 403 and nothing.code == "admin.support_grant_not_in_force",
          "nor through a grant that does not exist: 403 admin.support_grant_not_in_force")
    asked = platform.call("POST", f"/tenants/{tenant}/support-grants",
                          {"reason": "Ticket 4512: Ana cannot sign in", "scope": ["users:read"], "minutes": 15})
    grant = asked["id"]
    check(asked["state"] == "requested", "they ask the tenant for a grant of users:read for 15 minutes")
    waiting = through_grant(platform, tenant, grant, "GET", f"/users/{ana}")
    check(waiting.status == 403 and waiting.code == "admin.support_grant_not_in_force", "until it is approved, nothing is read")
    seen = [item["id"] for item in console.call("GET", "/support-grants")["items"]]
    check(grant in seen, "Ana sees it waiting in the console")
    approved = console.call("POST", f"/support-grants/{grant}:approve")
    check(approved["state"] == "active", f"and approves it, until {approved['expires_at']}")

    read = through_grant(platform, tenant, grant, "GET", f"/users/{ana}")
    check(read.status == 200 and read.json()["id"] == ana, "through it, the platform administrator reads Ana's account")
    listed = through_grant(platform, tenant, grant, "GET", "/users?search=ana")
    check(listed.status == 200 and ana in [item["id"] for item in listed.json()["items"]], "and finds her by her address")
    for method, path, what in [("GET", "/audit-records", "the audit log, outside its scope"),
                               ("POST", f"/users/{ana}:suspend", "a change")]:
        refused = through_grant(platform, tenant, grant, method, path)
        check(refused.status == 403 and refused.code == "admin.forbidden", f"but not {what}: 403 admin.forbidden")
    elsewhere = through_grant(platform, other, grant, "GET", "/users")
    check(elsewhere.status == 403 and elsewhere.code == "admin.support_grant_not_in_force",
          f"nor anything of {other}: the grant is not in force there")

    def used():
        records = operator.call("GET", "/audit-records?filter[action]=tenant.support_grant_used")["items"]
        return records if len(records) >= 2 else None

    records = until("the reads in the audit log", used)
    check(len(records) == 2 and all(record["details"]["grant_id"] == grant for record in records),
          "each of the two reads is in the tenant's audit log, tenant.support_grant_used")
    ended = console.call("POST", f"/support-grants/{grant}:end")
    check(ended["state"] == "ended", "Ana ends the grant")
    after = through_grant(platform, tenant, grant, "GET", f"/users/{ana}")
    check(after.status == 403 and after.code == "admin.support_grant_not_in_force", "and the next read is refused")

    second = platform.call("POST", f"/tenants/{tenant}/support-grants",
                           {"reason": "Ticket 4513", "scope": ["users:read"], "minutes": 15})["id"]
    operator.call("POST", f"/support-grants/{second}:approve")
    check(through_grant(platform, tenant, second, "GET", f"/users/{ana}").status == 200,
          "a second grant, approved by the operator, reads")
    in_tenant(tenant, "UPDATE tenant.support_grant SET requested_at = requested_at - interval '16 minutes', "
                      "answered_at = answered_at - interval '16 minutes', expires_at = expires_at - interval '16 minutes' "
                      f"WHERE id = '{second}';")
    shown("the script moves its time 16 minutes into the past, standing in for its quarter of an hour")
    late = through_grant(platform, tenant, second, "GET", f"/users/{ana}")
    check(late.status == 403 and late.code == "admin.support_grant_not_in_force", "then reads nothing")
    check(operator.call("GET", f"/support-grants/{second}")["state"] == "expired", "it is expired")


def a_finding_accepted(console, operator_id):
    step("A finding accepted for a week")
    before = console.call("GET", "/posture")
    found = findings(console, "administrator_without_phishing_resistant_factor")
    check([finding["object"]["id"] for finding in found] == [operator_id],
          f"the score is {before['score']}; the operator has no passkey: administrator_without_phishing_resistant_factor")
    accepted = console.call("POST", "/posture/acceptances", {
        "check": "administrator_without_phishing_resistant_factor", "object_id": operator_id,
        "reason": "The operator's security key arrives on Monday", "days": 7})
    check(accepted["expires_at"] > accepted["accepted_at"], f"Ana accepts it, with a reason, until {accepted['expires_at']}")
    after = console.call("GET", "/posture")
    found = findings(console, "administrator_without_phishing_resistant_factor")
    check(found[0]["accepted"] and after["findings"]["accepted"] == 1 and after["score"] == before["score"] + 20,
          f"the finding stays listed with its acceptance, and the score no longer counts it: {after['score']}")
    return after["score"]


def once_each(sequences):
    """The sequences in the order they came, each kept once, as a receiver
    drops a record it already has."""
    seen = set()
    return [sequence for sequence in sequences if not (sequence in seen or seen.add(sequence))]


def contiguous(sequences, first, last):
    """Whether `sequences`, once each is taken once, are every one from
    `first` to `last`, none missing."""
    return set(range(first, last + 1)) <= set(sequences) and min(sequences, default=first) >= first


def the_audit_log_delivered(operator, ids, team):
    step("The audit log in the security event management system")
    tenant_id = ids[operator.tenant]
    first = team["syslog"]["place"] + 1

    def caught_up():
        head = operator.call("GET", "/audit-chain")["head"]["sequence"]
        items = in_the_syslog_receiver(tenant_id)
        sequences = [item["sequence"] for item in items]
        return (head, items) if sequences and contiguous(sequences, first, head) else None

    head, items = until("every record in the syslog receiver", caught_up)
    sequences = once_each([item["sequence"] for item in items])
    check(sequences == sorted(sequences), f"the syslog receiver holds records {first} to {head} and more, in order")
    message = items[0]["message"]
    check(message.startswith("<110>1 ") and f'tenant_id="{tenant_id}"' in message
          and items[0]["record"]["tenant_id"] == tenant_id,
          "each an RFC 5424 message, with the tenant and the sequence in its structured data")
    shown(message[:120] + "…")
    lines = team["lines"]
    start = lines["stream"]["place"] + 1

    def lines_caught_up():
        sequences, signed = json_lines(lines["path"], lines["secret"])
        return (sequences, signed) if contiguous(sequences, start, head) else None

    _, signed = until("every record as JSON lines", lines_caught_up)
    check(signed, f"the JSON lines stream delivered records {start} to {head} too, each batch signed with its secret")


def the_receiver_down_and_back(operator, ids, team, score):
    step("The receiver down, and back")
    tenant_id = ids[operator.tenant]
    stream = team["syslog"]["id"]
    before = once_each([item["sequence"] for item in in_the_syslog_receiver(tenant_id)])
    syslog_receiver("stop")
    place = operator.call("GET", f"/audit-streams/{stream}")["place"]
    check(contiguous(before, team["syslog"]["place"] + 1, max(before)) and max(before) <= place,
          f"the receiver had every record up to {max(before)} when it stopped; the stream's place is {place}, "
          "the last record the receiver took")
    for name in ("Caio", "Clara"):
        operator.call("POST", "/users", {"email": f"{name.lower()}-{stream[:8]}@example.com", "display_name": name})
    shown("the operator adds two people, which the audit log records")

    def failing():
        found = operator.call("GET", f"/audit-streams/{stream}")
        return found if found["status"] == "failing" else None

    failed = until("the stream failing", failing)
    check(failed["attempts"] >= 3 and failed["last_error"] and failed["place"] == place,
          f"after {failed['attempts']} failed attempts in a row the stream is failing, its place kept: "
          f"{failed['last_error']}")
    posture = operator.call("GET", "/posture")
    found = findings(operator, "audit_stream_failing")
    check(len(found) == 1 and found[0]["object"]["id"] == stream and posture["score"] == score - 20,
          f"the posture's audit_stream_failing names it, and the score falls to {posture['score']}")
    alert_mails(team["contact"], "a check of the security posture started failing", count=2)
    check(True, "posture_worsened reaches the security contact again")

    syslog_receiver("start")
    until("the syslog receiver", syslog_receiver_answers)
    retried = operator.call("POST", f"/audit-streams/{stream}:retry")
    check(retried["status"] == "failing", "the operator asks for an attempt at once")

    def delivering():
        found = operator.call("GET", f"/audit-streams/{stream}")
        return found if found["status"] == "delivering" else None

    recovered = until("the stream delivering", delivering)
    check(recovered["attempts"] == 0, f"the stream is delivering again, at record {recovered['place']}")

    def caught_up():
        head = operator.call("GET", "/audit-chain")["head"]["sequence"]
        after = once_each([item["sequence"] for item in in_the_syslog_receiver(tenant_id)])
        return (head, after) if after and contiguous(after, place + 1, head) else None

    head, after = until("the records held, in the syslog receiver", caught_up)
    check(after == sorted(after) and after[0] == place + 1,
          f"the receiver, started again, got records {after[0]} to {after[-1]} in order, from the first it missed: "
          f"with the {len(before)} it had before, nothing is missing up to {head}")

    def failure_and_recovery():
        actions = {item["record"]["action"] for item in in_the_syslog_receiver(tenant_id) if item["record"]}
        return {"webhooks.audit_stream_failing", "webhooks.audit_stream_recovered"} <= actions or None

    # The recovery is recorded with the place it moved to, so it comes in
    # the batch after.
    until("the stream's failure and recovery, in the syslog receiver", failure_and_recovery)
    check(True, "among them, the stream's own failure, and then its recovery")


def tenants_apart(console, other_operator, ids, other):
    step("Tenants apart")
    stranger = Browser()
    stranger.cookies = dict(console.browser.cookies)
    stranger.csrf_token = console.browser.csrf_token
    for method, path in [("GET", "/me"), ("GET", "/users"), ("POST", "/step-up")]:
        answer = stranger.call(method, f"/tenants/{other}/console/api{path}")
        check(answer.status == 401 and answer.code == "console.not_authenticated",
              f"Ana's console cookie at {other}'s console, {method} {path}: 401 console.not_authenticated")
    theirs = {finding["check"] for finding in other_operator.call("GET", "/posture/findings")["items"]}
    check(not theirs & {"break_glass_account_used", "audit_stream_failing"},
          f"{other}'s posture names none of these findings")
    check(other_operator.call("GET", "/audit-streams")["items"] == [], f"{other} has no stream")
    check(in_the_syslog_receiver(ids[other]) == [], f"and the syslog receiver holds none of {other}'s records")


def main():
    sys.stdout.reconfigure(line_buffering=True)
    suffix = format(int(time.time() * 1000), "x")
    tenant, other = f"acme-{suffix}", f"globex-{suffix}"
    try:
        operator, operator_id, other_operator, ids, team = two_tenants(tenant, other, suffix)
        ana, _, console = an_administrator_in_the_console(operator, team, suffix)
        the_idle_limit(console, ana)
        a_passkey_required(console)
        a_key_revoked(console, operator, ana, team)
        break_glass(console, operator, team, ids, suffix)
        a_support_grant(console, operator, ana, other, suffix)
        score = a_finding_accepted(console, operator_id)
        the_audit_log_delivered(operator, ids, team)
        the_receiver_down_and_back(operator, ids, team, score)
        tenants_apart(console, other_operator, ids, other)
    except Failed as failure:
        print(f"\nThe demonstration stopped: {failure}", file=sys.stderr)
        sys.exit(1)
    print("\nThe demonstration of Milestone 22 passed.")


if __name__ == "__main__":
    main()
