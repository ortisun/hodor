# Troubleshooting the console

The problems an administrator meets while the console protects itself, and those of break-glass accounts and support grants. The audit log, `GET /audit-records`, records each administrator session that started, as `session.administrator_session_started`, and every change with its actor.

### The console asks me to sign in again although my account page works

**Cause.** The console's own session ended: nobody used the console for the tenant's idle limit, 15 minutes unless the tenant sets less, or it started more than 12 hours ago. The account pages follow the person's session, which lasts longer ([administrator sessions](../../architecture/admin-console.md#administrator-sessions)).

**Solution.** Give your password and second factor in the console's dialog. The console opens a new session of its own, and the screen you were on stays as it was.

### The console asks for my password before an action, a minute after I used it

**Cause.** The action is of level 2 or above, and you proved who you are more than five minutes ago. The console session is still in force; the action needs a recent sign-in ([recent authentication](../../architecture/admin-console.md#recent-authentication)).

**Solution.** Give your password and second factor in the dialog; the console then does what you asked. For the next five minutes, the actions of level 2 and above go through without asking.

### "This account cannot prove who it is here"

**Cause.** You sign in only through an identity provider, or with a passkey alone, and the console's dialog asks the steps of the tenant's own sign-in, which never accept those ways in. The console interface answered `409` with `console.step_up_unreachable`.

**Solution.** Choose "Sign out and sign in again", sign in as you usually do, and open the console again. You then have five minutes for actions of level 2 and above, and the idle limit for the rest.

### The console only offers to add a security key

**Cause.** The tenant requires that administrators sign in with a security key or a passkey, and you have neither. The console interface answers `403` with `console.enrollment_required` until you add one ([the rule](../../architecture/admin-console.md#the-rule-of-a-security-key-or-a-passkey)).

**Solution.** Follow the link to your account's security page, add a security key or a passkey, and come back to the console: it asks for the key in its dialog.

### The dialog asks for my security key, and I signed in with a password

**Cause.** The tenant requires a phishing-resistant sign-in of administrators, and you have a security key or a passkey.

**Solution.** Use it when the browser asks. If you no longer have it, ask another administrator to remove the lost key, then add a new one on your security page. When no administrator can sign in any more, an operator turns the rule off with `hodor-cli tenant administrator-sessions --slug <slug> --phishing-resistant off`, which needs no console.

### `401 console.step_up_required` from a program

**Cause.** The program calls the console interface, which is for the console only, with a person's session cookie.

**Solution.** Programs use [the administration interface](../../api/admin-api.md), with an access token or an API key; it does not ask for a recent sign-in.

### The posture reports a break-glass account I did not use

**Cause.** Someone signed in with it, stepped up with it, or an operator issued it a token with `hodor-cli admin bootstrap`, since it was last marked. The check `break_glass_account_used` stays until the account is marked again ([break-glass accounts](../../architecture/admin-console.md#break-glass-accounts)).

**Solution.** Find each use in the audit log with `filter[action]=identity.break_glass_account_used` and `filter[target]=<the user's identifier>`, and its session and address. If nobody expected it, treat it as a breach: end the account's sessions, change its password and second factor, and look at what the sessions did. Then [seal the account again](keep-break-glass-accounts.md#to-seal-an-account-again-after-a-use).

### `403 admin.support_grant_not_in_force` when reading through a grant

**Cause.** The grant is not in force in the tenant of the address: it is still waiting for an answer, it was denied, ended or expired, it was asked by another platform administrator, or it is a grant of another tenant. The answer is the same in every case ([reading through a support grant](../../api/admin-api.md#reading-through-a-support-grant)).

**Solution.** Read the grant from the system tenant, `GET /tenants/<slug>/support-grants/<grant id>`, and look at its `state`. An ended, denied or expired grant is never good again: ask for a new one.

### `403 admin.forbidden` when reading through a grant that is in force

**Cause.** The operation is not a `GET`, its permission is not in the grant's scope, or it is one of the operations that need a recent sign-in, such as exporting the audit log, which no grant allows.

**Solution.** Ask for a new grant with the permission the operation needs, listed beside it in [the routes](../../api/admin-api.md#routes). A grant never changes anything: ask the tenant's administrators to make the change.


### The posture reports an administrator who works every day as unused

**Cause.** The check `administrator_role_unused` counts as a use the start of an administrator session in the console and an administrative change in the audit log. A person who only reads through the administration interface with an access token leaves neither ([the security posture](../../api/admin-api.md#the-security-posture)).

**Solution.** A program that reads should be a service account with an API key, which holds the role instead of the person. If the person needs the role and reads through a program of their own, accept the finding with the reason, for up to 90 days.

### `404 tenant.posture_finding_not_found` when accepting a finding

**Cause.** The check and the object identifier name no finding the posture finds now: the finding stopped holding, or the identifier is not the one of its `object`, such as the identifier of a person rather than of their break-glass mark.

**Solution.** Read `GET /posture/findings` again and copy `check` and `object.id` of the finding.

### The score did not change after I fixed one of several findings

**Cause.** A check costs its points once, whatever the number of objects it finds. While any finding of the check is not accepted, the check fails.

**Solution.** Fix, or accept, every finding of the check. `checks` in `GET /posture` gives each check's number of findings, which does fall.
