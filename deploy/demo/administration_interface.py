#!/usr/bin/env python3
"""The demonstration of Milestone 21: the administration interface completed.

Runs against the development stack and does what two administrators, an
operator and the people of a tenant would do. A change sent with the
`ETag` of a stale read is refused with `412` and changes nothing; a
creation sent twice with one `Idempotency-Key` makes one person; a list is
searched by the start of an address, filtered, ordered and read a page at a
time. A person is suspended and reactivated, has their address changed and
verified, is given a temporary password that they replace at their next
sign-in, and is removed. The tenant gets a schema with a `department`
attribute, which a person's ID token carries through a claim mapper. The
audit log is searched by actor and event type, exported, and verified
offline with `hodor-cli audit verify`, which finds a record changed in a
copy; the export is itself a record of the log. Last, a tenant is deleted, the worker purges it, and its signed report
is read and checked. Every answer is checked; the first one that is not what
it should be stops the demonstration with a non-zero exit status.

    docker compose -f deploy/docker/compose.yaml up --build --wait
    python3 deploy/demo/administration_interface.py

It needs Python 3 and Docker, and nothing outside the standard library. A
tenant's deletion waits at least a day; the script moves the deletion date
of the tenant it deletes into the past in the stack's database, standing in
for that day, and the stack's worker purges every five seconds. The cut of
the audit log by the tenant's retention, at least 30 days, is not shown:
the server's tests cut a chain and verify it from its anchor. See
docs/operations/quick-start.md.
"""

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time

from authorization import Administrator
from demo import SERVER, Browser, Failed, check, cli, compose, link_from_message, request, shown, step, until
from external_identities import completed, rejected
from strong_authentication import REDIRECT_URI
from what_was_left_out import PASSWORD, SectorApplication, a_person, signed_in

# The owner of the stack's database, a placeholder credential of the stack:
# the script moves a deletion date with it, as no operation does.
OWNER_DATABASE_URL = "postgres://hodor_owner:dev-owner@postgres:5432/hodor"


def bootstrap(tenant, operator):
    """The tenant's first administrator, and the administrator's identifier."""
    said = dict(line.split(" ", 1) for line in
                cli("admin", "bootstrap", "--tenant", tenant, "--email", operator).splitlines())
    check(said.get("role") == "tenant_administrator", f"{operator} is an administrator of {tenant}")
    return Administrator(tenant, said["token"]), said["user"].split(" ")[0]


def admin_url(admin, path):
    return f"{SERVER}/tenants/{admin.tenant}/api/v1/administration{path}"


def sql(statement):
    done = subprocess.run(
        [*compose(), "exec", "-T", "postgres", "psql", OWNER_DATABASE_URL, "-v", "ON_ERROR_STOP=1", "-At",
         "-c", statement],
        capture_output=True, text=True, check=False,
    )
    if done.returncode != 0:
        raise Failed(f"the statement could not be run:\n{done.stderr}")
    return done.stdout.strip()


# ---------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------

def two_tenants(tenant, other, suffix):
    step("Two tenants, an administrator in each, and an application that signs people in")
    for slug in (tenant, other):
        cli("tenant", "create", "--slug", slug, "--name", slug)
        cli("keys", "rotate", "--tenant", slug)
    admin, admin_id = bootstrap(tenant, f"admin-{suffix}@example.com")
    bootstrap(other, f"admin-{suffix}@example.org")
    application = admin.call("POST", "/applications", {"name": "Travel", "first_party": True})["id"]
    made = admin.call("POST", f"/applications/{application}/clients", {
        "name": "Travel web", "type": "confidential", "grant_types": ["authorization_code"],
        "redirect_uris": [REDIRECT_URI], "allowed_scopes": ["openid"],
    })
    travel = SectorApplication(tenant, "Travel", made["id"], made["client_secret"], REDIRECT_URI)
    return admin, admin_id, travel


def two_administrators_change_one_client(admin, travel):
    step("Two administrators change the same client")
    address = admin_url(admin, f"/clients/{travel.client_id}")
    first_read = request("GET", address, None, admin.headers)
    tag = first_read.headers.get("ETag")
    check(first_read.status == 200 and tag, f"the first reads the client and its ETag, {tag}")
    changed = request("PATCH", address, {"name": "Travel desk"}, {**admin.headers, "If-Match": tag})
    new_tag = changed.headers.get("ETag")
    check(changed.status == 200 and new_tag and new_tag != tag,
          "the second, who read it too, renames it Travel desk with that tag: 200, and a new ETag")
    stale = request("PATCH", address, {"name": "Travel kiosk"}, {**admin.headers, "If-Match": tag})
    check(stale.status == 412 and stale.code == "request.precondition_failed" and stale.headers.get("ETag") == new_tag,
          "the first's change, with the tag of the first read, is refused: 412, with the current ETag")
    check(admin.call("GET", f"/clients/{travel.client_id}")["name"] == "Travel desk",
          "and changed nothing: the client is still Travel desk")
    again = request("GET", address, None, {**admin.headers, "If-None-Match": new_tag})
    check(again.status == 304 and not again.text, "read again with If-None-Match and the current tag: 304, no body")
    whole = request("PUT", admin_url(admin, "/request-limits"), {"limits": []}, admin.headers)
    check(whole.status == 428 and whole.code == "request.precondition_required",
          "a document replaced whole, the tenant's bounds on requests, is refused without If-Match: 428")


def one_key_one_person(admin, suffix):
    step("A creation sent twice with one Idempotency-Key")
    kim = f"kim-{suffix}@example.com"
    key = secrets.token_hex(16)
    body = {"email": kim, "display_name": "Kim"}
    first = request("POST", admin_url(admin, "/users"), body, {**admin.headers, "Idempotency-Key": key})
    check(first.status == 201 and first.headers.get("Idempotent-Replayed") is None, "the first makes Kim: 201")
    second = request("POST", admin_url(admin, "/users"), body, {**admin.headers, "Idempotency-Key": key})
    check(second.status == 201 and second.headers.get("Idempotent-Replayed") == "true"
          and second.json()["id"] == first.json()["id"],
          "the second, its answer lost on the way, is answered the first answer: Idempotent-Replayed: true")
    found = admin.call("GET", f"/users?filter[email]={kim}")["items"]
    check(len(found) == 1, f"there is one person with {kim}")
    other = request("POST", admin_url(admin, "/users"), {"email": f"kai-{suffix}@example.com"},
                    {**admin.headers, "Idempotency-Key": key})
    check(other.status == 422 and other.code == "request.idempotency_key_reused",
          "the same key with another request is refused: 422 request.idempotency_key_reused")


def lists(admin, suffix):
    step("Lists searched, filtered, ordered and read a page at a time")
    people = {}
    for name in ("Ivo", "Ines", "Iris"):
        address = f"{name.lower()}-{suffix}@example.com"
        people[name] = a_person(admin, address, name)
    found = admin.call("GET", f"/users?search=ines-{suffix}")["items"]
    check([item["display_name"] for item in found] == ["Ines"],
          f"a search by the start of an address, ines-{suffix}, finds Ines alone")
    names, cursor = [], None
    while True:
        page = admin.call("GET", "/users?search=i&filter[kind]=human&sort=-display_name&limit=1"
                                 + (f"&cursor={cursor}" if cursor else ""))
        names += [item["display_name"] for item in page["items"]]
        cursor = page.get("next_cursor")
        if not cursor:
            break
    check(names == ["Ivo", "Iris", "Ines"], f"the people whose names start with i, one a page, last name first: {names}")
    wrong = request("GET", admin_url(admin, "/users?filter[department]=sales"), None, admin.headers)
    check(wrong.status == 422 and wrong.code == "request.query_invalid",
          f"a filter the list does not have is refused, naming those it has: {wrong.json().get('detail')}")
    return people


def a_persons_life(admin, ivo, suffix):
    step("A person suspended, reactivated, given a new address and a temporary password, then removed")
    address = f"ivo-{suffix}@example.com"
    browser = signed_in(admin.tenant, address)
    tag = request("GET", admin_url(admin, f"/users/{ivo}"), None, admin.headers).headers.get("ETag")
    suspended = request("POST", admin_url(admin, f"/users/{ivo}:suspend"), {"reason": "on leave"},
                        {**admin.headers, "If-Match": tag})
    check(suspended.status == 200 and suspended.json()["status"] == "suspended", "Ivo is suspended")
    check(browser.call("GET", f"/tenants/{admin.tenant}/interaction/session").status == 401, "his session ended with it")
    check(not completed(Browser().sign_in(admin.tenant, address, PASSWORD)), "and he cannot sign in")
    suspended_list = admin.call("GET", "/users?filter[status]=suspended")["items"]
    check([item["id"] for item in suspended_list] == [ivo], "the list of suspended people names him alone")
    reactivated = admin.call("POST", f"/users/{ivo}:reactivate")
    check(reactivated["status"] == "active", "reactivated, he is active")
    check(completed(Browser().sign_in(admin.tenant, address, PASSWORD)), "and signs in again")

    new_address = f"ivo.costa-{suffix}@example.com"
    asked = admin.call("POST", f"/users/{ivo}:change-email", {"email": new_address})
    check(asked.get("email") == new_address, f"the administrator asks to change his address to {new_address}")
    check(completed(Browser().sign_in(admin.tenant, address, PASSWORD)),
          "until the new address is proved, the old one still signs him in")
    check(not completed(Browser().sign_in(admin.tenant, new_address, PASSWORD)), "and the new one does not")
    _, token = link_from_message(new_address, admin.tenant)
    shown("a message with a link reached the new address")
    confirmed = request("POST", f"{SERVER}/tenants/{admin.tenant}/interaction/email/confirm", {"token": token})
    check(confirmed.status == 200 and confirmed.json().get("email") == new_address, "following it proves the address")
    primary = [item for item in admin.call("GET", f"/users/{ivo}")["identifiers"] if item["kind"] == "email"]
    check([(item["value"], item["verified"], item["primary"]) for item in primary] == [(new_address, True, True)],
          "it is now his only address, verified and primary")
    check(completed(Browser().sign_in(admin.tenant, new_address, PASSWORD))
          and not completed(Browser().sign_in(admin.tenant, address, PASSWORD)),
          "he signs in with the new address, and the old one is nobody's")

    temporary = "temporary-" + secrets.token_urlsafe(12)
    chosen = "chosen-" + secrets.token_urlsafe(18)
    given = request("PUT", admin_url(admin, f"/users/{ivo}/password"), {"password": temporary}, admin.headers)
    check(given.status == 204, "the administrator gives him a temporary password")
    browser = Browser()
    waiting = browser.sign_in(admin.tenant, new_address, temporary)
    check(waiting.status == 200 and waiting.json().get("step") == "new_password",
          "signed in with it, the sign-in waits for a password of his own before any session")
    base = f"/tenants/{admin.tenant}/interaction/sign-in/steps/new_password"
    same = browser.call("POST", base, {"password": temporary})
    check(same.status == 422, f"the temporary one is refused: {same.code}")
    check(completed(browser.call("POST", base, {"password": chosen})), "his own completes the sign-in")

    removed = request("DELETE", admin_url(admin, f"/users/{ivo}"), None, admin.headers)
    check(removed.status == 204, "the administrator removes him")
    check(browser.call("GET", f"/tenants/{admin.tenant}/interaction/session").status == 401, "his session ended")
    check(rejected(Browser().sign_in(admin.tenant, new_address, chosen)) or not completed(
        Browser().sign_in(admin.tenant, new_address, chosen)), "and he signs in no more")
    kept = admin.call("GET", f"/users/{ivo}")
    check(kept["status"] == "deleted" and kept["identifiers"] == [] and kept["display_name"] is None,
          "only his identifier is kept: no address, no name")


def custom_attributes(admin, ana, ana_address, travel):
    step("A schema of custom attributes, and an attribute in an ID token")
    defined = request("PUT", admin_url(admin, "/custom-attributes/department"), {
        "type": "text", "display_name": "Department", "allowed_values": ["Sales", "Support", "Engineering"],
    }, admin.headers)
    check(defined.status == 201 and defined.json()["editable_by"] == "administrators",
          "the tenant's schema gets department, of three values, which administrators alone edit")
    wrong = request("PUT", admin_url(admin, f"/users/{ana}/attributes"), {"department": "Marketing"}, admin.headers)
    check(wrong.status == 422 and wrong.code == "identity.attribute_invalid"
          and "department" in wrong.text and "Marketing" not in wrong.text,
          "a value outside the schema is refused, naming the attribute and not the value")
    admin.call("PUT", f"/users/{ana}/attributes", {"department": "Sales"})
    check(admin.call("GET", f"/users/{ana}")["attributes"] == {"department": "Sales"}, "Ana is in Sales")
    admin.call("POST", f"/clients/{travel.client_id}/claim-mappers", {
        "claim": "department", "targets": ["id_token"],
        "source": {"kind": "custom_attribute", "attribute": "department"},
    })
    _, identity = travel.signed_in(signed_in(admin.tenant, ana_address))
    check(identity.get("department") == "Sales", "a claim mapper of Travel puts it in her ID token: Sales")


def the_audit_log(admin, admin_id, ivo, ana):
    step("The audit log searched by actor and event type")
    actor = f"user:{admin_id}"

    def suspended():
        return admin.call("GET", f"/audit-records?filter[actor]={actor}&filter[action]=identity.user_suspended")["items"]

    records = until("the record of the suspension", suspended)
    check(len(records) == 1 and records[0]["details"].get("user_id") == ivo,
          "the administrator suspended one person: Ivo")
    shown(f"record {records[0]['sequence']}, from {records[0]['address']}")
    changed = until("the record of Ana's attributes", lambda: admin.call(
        "GET", f"/audit-records?filter[target]={ana}&filter[action]=identity.attributes_changed")["items"])
    check("Sales" not in json.dumps(changed), "the change of Ana's attributes is recorded without the value")

    step("The audit log exported, and verified offline")
    retention = admin.call("PUT", "/retention", {"audit_records_days": 365, "sessions_days": None})
    check(retention["audit_records_days"] == 365, "the tenant keeps its audit records 365 days")
    exported = request("GET", admin_url(admin, "/audit-records/export"), None, admin.headers)
    lines = exported.text.splitlines()
    check(exported.status == 200 and exported.headers.get("Content-Type") == "application/x-ndjson" and len(lines) > 10,
          f"the export is NDJSON, {len(lines)} lines")
    folder = tempfile.mkdtemp(prefix="hodor-milestone-21-")
    # The command line tool runs as a user of its own, which must read the
    # exports mounted from here. A folder from mkdtemp is the runner's alone,
    # which Linux enforces and Docker Desktop on macOS does not.
    os.chmod(folder, 0o755)
    try:
        with open(os.path.join(folder, "audit.ndjson"), "w", encoding="utf-8") as file:
            file.write(exported.text)
        os.chmod(os.path.join(folder, "audit.ndjson"), 0o644)
        said = cli("audit", "verify", "--file", "/export/audit.ndjson", volumes=[f"{folder}:/export:ro"])
        check(said.startswith("intact: "), f"hodor-cli audit verify, with no database: {said}")
        tampered = [json.loads(line) for line in lines]
        victim = next(record for record in tampered if record.get("action") == "identity.user_suspended")
        victim["details"]["reason"] = "nothing happened"
        with open(os.path.join(folder, "tampered.ndjson"), "w", encoding="utf-8") as file:
            file.write("\n".join(json.dumps(record, separators=(",", ":")) for record in tampered) + "\n")
        os.chmod(os.path.join(folder, "tampered.ndjson"), 0o644)
        try:
            cli("audit", "verify", "--file", "/export/tampered.ndjson", volumes=[f"{folder}:/export:ro"])
            found = None
        except Failed as failure:
            found = str(failure)
        check(found is not None and f"broken at record {victim['sequence']}" in found,
              f"a copy with the suspension's reason changed is broken at record {victim['sequence']}")
    finally:
        for name in ("audit.ndjson", "tampered.ndjson"):
            path = os.path.join(folder, name)
            if os.path.exists(path):
                os.remove(path)
        os.rmdir(folder)
    # The export opens with a line naming its format and closes with a last
    # line, so its records are the lines that carry a sequence.
    records = [record for record in map(json.loads, lines) if "sequence" in record]
    last_exported = records[-1]["sequence"]

    # The export is itself a record of the log, by the administrator, after
    # the run it holds: which run, how many records, nothing of what they say.
    def export_recorded():
        return admin.call("GET", f"/audit-records?filter[actor]={actor}&filter[action]=audit.exported")["items"]

    recorded = until("the record of the export", export_recorded)
    check(len(recorded) == 1 and recorded[0]["details"] == {
        "first_sequence": records[0]["sequence"], "last_sequence": last_exported,
        "records": len(records), "next_sequence": None,
    }, f"the export is recorded: records {records[0]['sequence']} to {last_exported}, {len(records)} of them")
    check(recorded[0]["sequence"] > last_exported,
          f"its record, {recorded[0]['sequence']}, follows the run it exported")
    chain = admin.call("GET", "/audit-chain")
    # Records written after the export may move the head further, never back.
    check(chain["anchor"] is None and chain["head"]["sequence"] >= recorded[0]["sequence"],
          f"the chain ends at record {chain['head']['sequence']}, never cut")


def a_tenant_deleted(doomed, other, suffix):
    step("A tenant deleted, purged, and its report read")
    cli("tenant", "create", "--slug", doomed, "--name", doomed)
    doomed_admin, _ = bootstrap(doomed, f"admin-{suffix}@example.net")
    a_person(doomed_admin, f"umi-{suffix}@example.net", "Umi")
    said = cli("tenant", "delete", "--slug", doomed, "--grace-days", "1")
    check(said.startswith(f"{doomed} pending_deletion "), f"its deletion is scheduled a day from now: {said}")
    refused = request("GET", f"{SERVER}/tenants/{doomed}/.well-known/openid-configuration")
    check(refused.status == 403 and refused.code == "tenant.suspended", "from then on it serves nothing: 403")
    sql(f"""BEGIN;
SELECT set_config('app.tenant_id', tenant_id::text, true) FROM platform.tenant_directory WHERE slug = '{doomed}';
UPDATE tenant.tenant SET deletion_scheduled_for = now() - interval '1 second' WHERE slug = '{doomed}';
COMMIT;""")
    shown("the script moves the deletion date into the past, standing in for the day of grace")

    def gone():
        return request("GET", f"{SERVER}/tenants/{doomed}/.well-known/openid-configuration").status == 404

    until("the purge", gone)
    check(True, "the worker purged it: its address answers 404, as if it never existed")

    def report():
        try:
            return cli("tenant", "purge-report", "--slug", doomed)
        except Failed:
            return None

    said = until("the report", report).splitlines()
    signed = json.loads(said[0])
    tables = {item["table"]: item["rows"] for item in signed["tables"]}
    check(signed["slug"] == doomed and signed["rows"] > 0 and tables.get("identity.user", 0) >= 2
          and signed["audit_chain"]["records"] > 0,
          f"the report counts {signed['rows']} rows removed, table by table over the {len(tables)} tenant tables, "
          "its people and its audit chain among them")
    check(said[-1].startswith("signature verified with key "), f"hodor-cli checks its signature: {said[-1]}")
    check(request("GET", f"{SERVER}/tenants/{other}/.well-known/openid-configuration").status == 200,
          f"{other} is still answered")


def main():
    sys.stdout.reconfigure(line_buffering=True)
    suffix = format(int(time.time() * 1000), "x")
    tenant, other, doomed = f"acme-{suffix}", f"globex-{suffix}", f"umbrella-{suffix}"
    ana_address = f"ana-{suffix}@example.com"
    try:
        admin, admin_id, travel = two_tenants(tenant, other, suffix)
        ana = a_person(admin, ana_address, "Ana Lima")
        two_administrators_change_one_client(admin, travel)
        one_key_one_person(admin, suffix)
        people = lists(admin, suffix)
        a_persons_life(admin, people["Ivo"], suffix)
        custom_attributes(admin, ana, ana_address, travel)
        the_audit_log(admin, admin_id, people["Ivo"], ana)
        a_tenant_deleted(doomed, other, suffix)
    except Failed as failure:
        print(f"\nThe demonstration stopped: {failure}", file=sys.stderr)
        sys.exit(1)
    print("\nThe demonstration of Milestone 21 passed.")


if __name__ == "__main__":
    main()
