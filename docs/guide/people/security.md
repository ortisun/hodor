# Security of people's accounts

What protects a person's account while it is managed, and what an administrator must do.

## What Hodor does

| Protection | How |
|---|---|
| A removed or suspended person loses access at once | Their sessions end and their grants are revoked in the same change; refresh, introspection, UserInfo and the administration interface ask again whether the person may sign in ([Threat-General-24](../../security/threat-model.md#general-stride)) |
| An address is never used before it is proved | A new address waits in the link sent to it; the person asks only soon after signing in; the previous address is told ([Threat-General-22](../../security/threat-model.md#general-stride)) |
| A temporary password never becomes the person's password | No session starts on it; the person replaces it after their second factor; it is judged by the policy and the list of breached passwords ([Threat-General-23](../../security/threat-model.md#general-stride)) |
| Two administrators do not overwrite each other | Every change of a person and of a policy takes `If-Match` ([the conventions](../../api/admin-conventions.md)) |
| Every change is attributable | The audit log records each change with its actor and never an address or a password |

## What an administrator must do

- **Give a temporary password over a channel you trust**, and never by email to the address you are replacing: whoever reads that mailbox could sign in first.
- **Suspend rather than remove** when the person may come back: a removal erases them.
- **Read before you change**, and send the tag: a `412` means someone else changed the person, and you should look again.
- **Tell people that a resource server checking tokens by their signature alone** keeps accepting an access token until it expires, even after the person was removed. Use introspection where that matters.

## Related

- [The threat model](../../security/threat-model.md)
- [Decision 0111](../../decisions/0111-managing-people.md)
