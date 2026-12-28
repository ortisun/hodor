# Draft and test a policy

Write a policy in Rego for a resource server bound to Open Policy Agent, have Hodor check and test it, try it against requests you write, and publish it once its tests pass. Every change to a policy goes through these steps: a version never changes, so editing a policy is drafting a new version.

## Before you begin

- A resource server [bound to Open Policy Agent](define-roles-and-permissions.md#to-bind-a-resource-server-to-an-engine), and an instance of Open Policy Agent that pulls the tenant's bundle, registered by whoever operates the installation ([instances](../../architecture/contexts/authorization.md#instances)).
- Hodor's worker running with `HODOR_OPEN_POLICY_AGENT_BINARY` set: it checks, tests and simulates versions.
- The package of the resource server's policy. `hodor-cli policy-agent bundle-name --tenant acme --namespace https://api.example.com` prints it, `hodor.tenants.t<tenant>.resource_servers.r<namespace>`; the policy answers with its rule `decision` ([the decision path](../../architecture/contexts/authorization.md#the-decision-path)).
- An administrator whose role holds `policies:write`, which `tenant_administrator` holds, or `policies:read` only to read versions and the status.
- For the administration interface, an access token of the administration interface. A `POST` takes an `Idempotency-Key`, and checking or testing a version also sends `If-Match` with the tag of the version's read ([the conventions](../../api/admin-conventions.md#changing-what-someone-else-changed)).
- To publish, `hodor-cli` on a machine that holds the installation's bundle signing key and reaches the tenant's database.

## To draft a version

A version holds Rego modules, `data.json` documents and tests, files whose name ends in `_test.rego`. Each file has a path under the tenant's tree, such as `resource_servers/r<namespace>/policy.rego`.

```rego
package hodor.tenants.t<tenant>.resource_servers.r<namespace>

import rego.v1

default decision := {"allow": false, "reason": "not_the_owner"}

decision := {"allow": true, "reason": "owner_may_read"} if {
    input.action == "read"
    input.resource.attributes.owner == input.subject.id
}
```

#### With the administration console

1. Under **Authorization**, choose **Policies**.
2. Choose **Draft a version**. To start from a version that exists, open it and choose **Draft from this version** instead: its files fill the editor.
3. For each file, type its **Path** and its **Contents**. Choose **Add a file** for another, and **Remove the file** to drop one. Tab inserts two spaces.
4. Choose **Save the draft**.

The console opens the new version's page. The editor has no syntax colors: the check below reports each error with its file and line.

#### With hodor-cli

Put the files in a directory, at the paths they have under the tenant's tree, then:

```bash
hodor-cli policy draft --tenant acme --directory ./policy
```

```text
3	draft	tenant	2026-11-28T10:31:07Z	5b1f0c2e9a7d4b38c6e1f02a9d7b3c45e8f1a6d29c0b4e73f5a8d1c6b2e9f074
```

The columns are the version's number, its state, who wrote it, when it last changed and its digest.

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/policy-versions \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H "Idempotency-Key: $(uuidgen)" \
  -d '{"files": [{"path": "resource_servers/r<namespace>/policy.rego",
                  "contents": "package hodor.tenants.t<tenant>.resource_servers.r<namespace>\n..."}]}'
```

```json
{
  "number": 3,
  "written_by": "tenant",
  "digest": "5b1f0c2e9a7d4b38c6e1f02a9d7b3c45e8f1a6d29c0b4e73f5a8d1c6b2e9f074",
  "state": "draft",
  "drafted_at": "2026-11-28T10:31:07Z",
  "changed_at": "2026-11-28T10:31:07Z"
}
```

A version drafted through the console or the administration interface is the tenant's own, and runs only in an instance of the tenant's own.

## To check and test a version

Checking compiles the version in strict mode against Hodor's capabilities file. Testing runs its tests. Both are done by the worker on its next pass.

| State | Means |
|---|---|
| `draft` | Drafted, not checked |
| `validating` | Waiting for the worker to check it |
| `validated` | It compiles |
| `testing` | Waiting for the worker to run its tests |
| `tested` | Its tests pass. Only a tested version can be published |
| `rejected` | It did not compile, a test failed, or a run took too long. Final: the report says why, and the fix is a new version |

#### With the administration console

1. On the version's page, choose **Check**.
2. After a moment, choose **Read again**. The console does not ask by itself. The **State** says where the version is, and the **Report** lists each problem with its file and line.
3. Once the version is checked, choose **Test**, then **Read again**. The **Report** lists each test, passed or failed.

#### With hodor-cli

```bash
hodor-cli policy validate --tenant acme --version 3
hodor-cli policy test --tenant acme --version 3
```

```text
3	tested	tenant	2026-11-28T10:33:40Z	5b1f0c2e9a7d4b38c6e1f02a9d7b3c45e8f1a6d29c0b4e73f5a8d1c6b2e9f074
PASS	hodor.tenants.t<tenant>.resource_servers.r<namespace>.test_owner_may_read
```

Each command waits up to a minute for the worker's report; `--wait 0` does not wait. A rejected version ends the command with `authorization.policy_version_rejected` and its report, one problem a line as `<file>:<line>: <code>: <message>`.

#### With the administration interface

Read the version, then ask with its tag:

```bash
curl -s -i http://localhost:8080/tenants/acme/api/v1/administration/policy-versions/3 \
  -H "Authorization: Bearer <the token>"
```

```bash
curl -s -X POST "http://localhost:8080/tenants/acme/api/v1/administration/policy-versions/3:validate" \
  -H "Authorization: Bearer <the token>" \
  -H 'If-Match: "<the tag read>"' \
  -H "Idempotency-Key: $(uuidgen)"
```

The answer is `202` with the version `validating`. Read the version again until its `state` is `validated` or `rejected`, then do the same with `:test`. The `report` holds `diagnostics`, each with its `file`, `row`, `code` and `message`, and `tests`, each with its `package`, `name` and whether it `passed`.

## To simulate a version

A simulation evaluates a checked or tested version, and the published one, against up to 100 inputs you write, each the `input` document the engine would send ([the input](../../architecture/contexts/authorization.md#the-input)). It shows, for each input, both answers and whether they differ. The inputs are erased once the simulation is done; still, write made-up subjects, as you would in a test.

```json
[
  { "namespace": "https://api.example.com",
    "subject": { "kind": "user", "id": "u-1", "attributes": {} },
    "resource": { "kind": "document", "id": "d-42", "attributes": { "owner": "u-1" } },
    "action": "read", "context": {} },
  { "namespace": "https://api.example.com",
    "subject": { "kind": "user", "id": "u-2", "attributes": {} },
    "resource": { "kind": "document", "id": "d-42", "attributes": { "owner": "u-1" } },
    "action": "read", "context": {} }
]
```

#### With the administration console

1. On the version's page, choose **Simulate**.
2. Choose the **Resource server**, and paste the **Inputs**, a JSON array of at most 100 objects. The console refuses anything else before sending it.
3. Choose **Simulate**, wait a moment, then choose **Read again**.
4. For each input, the results show **This version**, **Published** and whether they **Differ**.

#### With hodor-cli

```bash
hodor-cli policy simulate --tenant acme --version 3 \
  --namespace https://api.example.com --inputs inputs.json
```

```text
0193f4b0-2a1c-7d3e-9f5a-6b7c8d9e0f1a	done	compared with version 2
0	same	{"allow":true,"reason":"owner_may_read"}	{"allow":true,"reason":"owner_may_read"}
1	differs	{"allow":false,"reason":"not_the_owner"}	{"allow":true,"reason":"policy_allowed"}
```

#### With the administration interface

```bash
curl -s -X POST "http://localhost:8080/tenants/acme/api/v1/administration/policy-versions/3/simulations" \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H "Idempotency-Key: $(uuidgen)" \
  -d "{\"resource_server_id\": \"0193f0b2-4c1d-7a8e-9f20-3b4c5d6e7f80\", \"inputs\": $(cat inputs.json)}"
```

The answer is `202` with the simulation `waiting` and its `simulation_id`. Read it until it is `done`:

```bash
curl -s http://localhost:8080/tenants/acme/api/v1/administration/policy-simulations/0193f4b0-2a1c-7d3e-9f5a-6b7c8d9e0f1a \
  -H "Authorization: Bearer <the token>"
```

```json
{
  "simulation_id": "0193f4b0-2a1c-7d3e-9f5a-6b7c8d9e0f1a",
  "version": 3,
  "namespace": "https://api.example.com",
  "state": "done",
  "compared_with": 2,
  "results": [
    { "index": 0, "candidate": { "allow": true, "reason": "owner_may_read" }, "published": { "allow": true, "reason": "owner_may_read" }, "differs": false },
    { "index": 1, "candidate": { "allow": false, "reason": "not_the_owner" }, "published": { "allow": true, "reason": "policy_allowed" }, "differs": true }
  ],
  "asked_at": "2026-11-28T10:35:12Z",
  "done_at": "2026-11-28T10:35:14Z"
}
```

## To publish a version

Publishing builds the tenant's next bundle from a tested version, without its tests, and signs it with the installation's bundle signing key. Only `hodor-cli` holds that key, so a version is published from the command line, never from the console or the administration interface ([Decision 0118](../../decisions/0118-the-console-catalog-of-operations.md)).

#### With the administration console

The console does not publish. On the page of a tested version, **Publish with hodor-cli** shows the command, with the tenant and the version filled in, to copy to the machine that holds the key.

#### With hodor-cli

```bash
export HODOR_OPEN_POLICY_AGENT_SIGNING_KEY_FILE=/etc/hodor/bundle-signing-key.pem
hodor-cli policy publish --tenant acme --version 3
```

```text
4	3	"b2c9e4f1a7d03c58e61f0a9b2d4c7e3f5a8b1d0c6e9f2a4b7d3c5e8f1a0b6c9d"
```

The columns are the new revision, the version it was built from and the bundle's tag. `HODOR_OPEN_POLICY_AGENT_SIGNING_KEY_ID` names the key, `hodor` by default.

#### With the administration interface

The interface does not publish. `GET /policy-status` shows what is published.

## To roll back

A rollback publishes the version an earlier revision was built from, as a new revision: after a rollback from revision 4 to revision 2, the latest revision is 5, with the files of 2.

#### With the administration console

The console does not roll back. The **Policies** screen shows the latest revision and the version it was built from.

#### With hodor-cli

```bash
hodor-cli policy rollback --tenant acme --revision 2
```

```text
5	2	"7f3a0d9c1e5b82466a0c3e9f1b4d7a2c5e8f0b3d6a9c1e4f7b2d5a8c0e3f6b9a"
```

#### With the administration interface

The interface does not roll back.

## To see what is published

An instance pulls the new revision on its own schedule, a minute or two by default. Until every instance that should run it says it does, the status says activation is pending.

#### With the administration console

Under **Authorization**, choose **Policies**. The screen shows the latest revision, when it was published and the version it came from, and for each instance whether it **Runs the latest revision** or which revision it runs. Versions are listed below, newest first, each with its state, who wrote it and when it last changed.

#### With hodor-cli

```bash
hodor-cli policy status --tenant acme
```

```text
revision 4	tenant	2026-11-28T10:40:02Z	version 3	active
acme-opa-1	own	4	2026-11-28T10:41:15Z	
```

`hodor-cli policy versions --tenant acme` lists the latest versions, and `hodor-cli policy show --tenant acme --version 3` shows one with its files and report.

#### With the administration interface

```bash
curl -s http://localhost:8080/tenants/acme/api/v1/administration/policy-status \
  -H "Authorization: Bearer <the token>"
```

`GET /policy-versions` lists the versions, and `GET /policy-versions/{number}` answers one with its files and report.

## What changes

Drafting, checking, testing and simulating change nothing that decides: the published revision keeps answering. Publishing and rolling back change the policy every instance runs once it pulls the new revision; a decision made with an older revision more than five minutes after the new one was published is `indeterminate`. The audit log records `authorization.policy_version_drafted`, `authorization.policy_version_checked` when the worker has checked or tested a version, and `authorization.policy_version_published`, with whether it was a rollback. No event carries a file, an input or a result.

## Related

- [The policy lifecycle](../../architecture/contexts/authorization.md#the-policy-lifecycle)
- [Open Policy Agent as an engine](../../architecture/contexts/authorization.md#open-policy-agent-as-an-engine): the input, the answer and failures
- [Bundles](../../architecture/contexts/authorization.md#bundles): signing and instances
- [Policies for Open Policy Agent in the administration interface](../../api/admin-api.md#policies-for-open-policy-agent)
