# Security of people's accounts

What protects a person's account while it is managed, and what an administrator must do.

## What Hodor does

| Protection | How |
|---|---|
| A removed or suspended person loses access at once | Their sessions end and their grants are revoked in the same change; refresh, introspection, UserInfo and the administration interface ask again whether the person may sign in ([Threat-General-24](../../security/threat-model.md#general-stride)) |
| An address is never used before it is proved | A new address waits in the link sent to it; the person asks only soon after signing in; the previous address is told ([Threat-General-22](../../security/threat-model.md#general-stride)) |
| A temporary password never becomes the person's password | No session starts on it; the person replaces it after their second factor; it is judged by the policy and the list of breached passwords ([Threat-General-23](../../security/threat-model.md#general-stride)) |
| Two administrators do not overwrite each other | Every change of a person and of a policy takes `If-Match` ([the conventions](../../api/admin-conventions.md)) |
| A person never reaches another's sessions, applications, agreements or links | Every route of the account pages reads the person of the session, in the tenant of the address; another's is answered as one that does not exist ([Threat-Identity-05](../../security/threat-model.md#people-and-their-attributes)) |
| An identity is never linked on an email address | Linking needs a sign-in of the last five minutes and the provider's own proof, in the same session; the identity is found by its subject ([Threat-Federation-13](../../security/threat-model.md#social-login-and-federation)) |
| Nobody unlinks their last way in | Unlinking is refused when no password, passkey or other link would be left ([Threat-Federation-14](../../security/threat-model.md#social-login-and-federation)) |
| A second factor added by someone else is noticed | The person is told by email ([Threat-Identity-06](../../security/threat-model.md#people-and-their-attributes)) |
| Recovery never passes a second factor | The sign-in it ends with asks the second factor as any sign-in does ([Threat-Identity-07](../../security/threat-model.md#people-and-their-attributes)) |
| A person's export holds only their own data | It is read from the person's own rows in their tenant; of the audit records, another user is never named and a record that names one keeps no details ([Threat-Identity-08](../../security/threat-model.md#people-and-their-attributes)) |
| A stolen session cannot export or delete the account | Both need a sign-in of the last five minutes; a deletion waits the tenant's grace, tells the person by email, and is cancelled by their next sign-in ([Threat-Identity-09](../../security/threat-model.md#people-and-their-attributes)) |
| A deleted person is gone from every part of Hodor | Erasure removes their rows from every context in the same change, and a test fails for a table it forgets ([Threat-Identity-10](../../security/threat-model.md#people-and-their-attributes)) |
| Every change is attributable | The audit log records each change with its actor and never an address or a password |
| A trusted browser never stands for a factor, and a copied cookie is worth little (Issue-192, not built yet) | Trust needs both factors of the last five minutes on that very browser, never counts towards the second factor policy or an `acr`, and ends at a password reset; the device cookie holds a random identifier only, never a fingerprint ([Threat-General-43](../../security/threat-model.md#general-stride), [Threat-Identity-15](../../security/threat-model.md#people-and-their-attributes)) |
| Where people sign in from is kept coarse and short (Issue-192, not built yet) | A country, a region and whole degrees, and the `/24` or `/64` of an address, for the tenant's history; in the person's export and erased with them ([Threat-Identity-14](../../security/threat-model.md#people-and-their-attributes)) |

## What an administrator must do

- **Give a temporary password over a channel you trust**, and never by email to the address you are replacing: whoever reads that mailbox could sign in first.
- **Suspend rather than remove** when the person may come back: a removal erases them.
- **Check who asks** before you export a person's data or remove them on request: Hodor cannot tell who wrote to the tenant. Give `users:export` only to those who answer such requests, and send the file through a channel you trust.
- **Read before you change**, and send the tag: a `412` means someone else changed the person, and you should look again.
- **Turn trusted devices on only with a flow that keeps asking what matters** (Issue-192): keep `assurance_not_reached` in the condition of the second factor, and tell people not to trust a shared computer ([use risk signals and trusted devices](use-risk-signals-and-trusted-devices.md)).
- **Tell people that a resource server checking tokens by their signature alone** keeps accepting an access token until it expires, even after the person was removed. Use introspection where that matters.

## Related

- [The threat model](../../security/threat-model.md)
- [Decision 0111](../../decisions/0111-managing-people.md)
