# Troubleshooting the console

The problems an administrator meets while the console protects itself. The audit log, `GET /audit-records`, records each administrator session that started, as `session.administrator_session_started`, and every change with its actor.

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
