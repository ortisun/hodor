# Manage your own account: sessions, applications, agreements, linked identities and your data

This page is for a person of a tenant. You sign in with your organization's account when it routes you to its provider. On the account pages you see where you are signed in and which applications use each of those sessions, sign one application out or end a session, read what you agreed to and withdraw it, link the identity you have at another provider, download everything the tenant keeps about you, ask for your account to be deleted, and choose the language and appearance of the pages.

## Before you begin

- Be signed in to the tenant: open `/t/<tenant>/account`.
- Linking or unlinking an identity, downloading your data and asking for your account's deletion need a sign-in of the last five minutes. The page asks you to sign in again otherwise, and brings you back.

## To sign in with your organization's account

Your organization may sign you in with its own provider, such as its Microsoft Entra ID or its Okta. On the sign-in page:

1. Type your email address and choose **Continue**.
2. If your organization sends addresses like yours to its provider, the page says **Taking you to** and its name, and you sign in there. If it offers several, choose one; if it also lets you use a password, **Continue with a password** goes on as before.
3. If the page says **Your organization's sign-in is not available right now**, ask whoever runs it: its provider is turned off.

When your organization signs you in with its provider, your password, your passkey and the codes or links by email no longer let you in here, and you cannot register or recover a password with your work address: you sign in at your organization's provider instead.

## To see your sessions and their applications

1. On the account page, choose **Your sessions and their applications**.
2. Each session shows its device, such as "Firefox on Linux", the address it started from, when it started and when it was last used. The one marked **This browser** is the one you are using.
3. Under each session are the applications you signed in to with it.

A session you do not recognize is one to end, and then change your password from the security page.

From Issue-193, not built yet, each session also shows its approximate place, the region and the country, such as "near São Paulo, Brazil", guessed from its address when your organization's operator gives Hodor a geolocation database, and "Trusted device" when you trust the device it was started on. Places can be wrong: a virtual private network or a mobile network puts you elsewhere.

## To read your recent sign-ins

From Issue-193, not built yet.

1. On the sessions page, open **Recent sign-ins**.
2. Each line says when you signed in, on which device, from which address and place, how, such as "password and a code", and what happened: signed in, proved yourself again, or refused because you were signed in on too many devices.

You see your latest 100 sign-ins of the last 90 days, or of as long as your organization keeps them. A sign-in you do not recognize is a reason to end its session if it is still active, and to change your password.

## When you are signed in on too many devices

Your organization may limit how many devices you are signed in on at once ([limit how many sessions a person holds at once](limit-concurrent-sessions.md)). From Issue-193, not built yet:

- If it ends your oldest session, signing in once more signs you out of the device you signed in on first; that device says so at its next visit.
- If it refuses the new sign-in, the sign-in page says so after your last step. Sign out on a device you no longer use, or end its session from this page on another device, then sign in again.
- Signing in again in the same browser, for example when an application asks you to prove who you are again, ends the session that browser held, and the applications of that session sign you in again without asking.

## To sign one application out of a session

1. On the sessions page, find the session and the application.
2. Choose **Sign out of** and the application's name.

The application loses what it held: its refresh tokens stop working, and it is told to end its own session, through its back-channel logout address and, for this browser, its front-channel logout address. Your session, and every other application signed in with it, stay. While your session lasts the application may sign you in again without asking; to stop that too, end the session.

## To end a session

- Choose **End this session** beside any session but this browser's.
- Choose **End every other session** to end all of them but this browser's.
- To end this browser's session, choose **Sign out** on the account page.

The applications of each ended session are told, as when you sign out.

## To read and withdraw what you agreed to

1. On the account page, under **Applications you let in**, each application is listed with what it may do and until when.
2. Choose **Withdraw** beside one: it loses access, and asks you again next time.
3. Open **History of your agreements** to see each time you agreed, refused or withdrew, and when an administrator withdrew one for you.

## To link the identity you have at another provider

1. On the account page, choose **Identities you sign in with elsewhere**.
2. Choose **Link** and the provider, such as **Link Google**. Sign in again first if the page asks.
3. Sign in at the provider. You come back to the page, which says the identity is linked.

From then on you can sign in to the tenant through that provider. An identity is linked only after you prove both sides: your account, by being signed in, and the identity, at the provider. Hodor never links an identity because its email address matches yours. An identity linked to an account already, yours or another, is refused.

## When a provider says you already have an account

You may sign in through a provider for the first time with the address you already use here, such as **Continue with Google** when you registered with a password. The sign-in page then says that you already have an account with the address you use at Google, and asks you to sign in to it to link Google.

1. On the same sign-in page, sign in to your account as usual: your address and password, or your passkey, or another provider you linked before. Give your second factor if the page asks.
2. You are signed in, and Google is linked: from then on **Continue with Google** signs you in to this account.

A code or a link by email does not link the provider: it proves your mailbox, which Google already vouched for. If you sign in that way, you are signed in and nothing is linked; link Google from **Identities you sign in with elsewhere** instead. If you do not recognize the account, do not sign in to it: someone may have made it with your address. Ask the tenant's administrators.

Your organization may have set its own provider to link the accounts of its domain by itself: then you are signed in at once, and the provider is linked.

## To unlink an identity

1. On the same page, choose **Unlink** beside it. Sign in again first if the page asks.

You cannot unlink your last way in: when you have no password, no passkey and no other linked identity, the page says so. Set a password first, with **Forgot your password?** on the sign-in page, or link another identity.

## To download your data

1. On the account page, choose **Your data**. Sign in again first if the page asks.
2. Choose **Download your data**. Your browser saves a file, `hodor-<tenant>-data.json`.

The file holds everything the tenant's Hodor keeps about you, in JSON, a format programs read: your profile, names and addresses, the attributes the tenant keeps of you, the addresses and usernames you sign in with, the groups and organizations you belong to, your factors, without any secret, your sessions and the applications in each, what you agreed to, the identities you linked, and the records of the audit log about you, up to the latest 10,000. It holds nothing of anyone else: when an administrator acted on your account, the record says that another user did, not who. Keep the file safe: it says a great deal about you.

## To delete your account

1. On the account page, choose **Your data**. Sign in again first if the page asks.
2. Under **Delete your account**, read how long the tenant waits, type `delete` and choose **Delete your account**.

You are signed out of every session and every application at once, and a message tells your address when the deletion will be done. Until then nothing is deleted: **signing in again keeps your account**, and the applications ask you to sign in again as after any sign-out. Once the moment passes, your names, addresses, attributes, password, factors, sessions, agreements and linked identities are deleted for good, and nobody can sign in as you. What stays is your identifier, a code that names nobody, on the records of the audit log, which the tenant keeps as long as its rules say, with the addresses your requests came from. Applications you used keep what they hold of you themselves: ask each of them.

An administrator of the tenant can also delete your account at once, or download your data for you, when you ask them.

## To choose the language and appearance

At the bottom of every page, choose **Language** and **Appearance**. The pages change at once and remember your choice in this browser, for every tenant of this address. Until you choose, they follow your browser's language and your device's light or dark setting.

## What else you are told

- **A second factor added** to your account, an authenticator application, a security key or a passkey, sends a message to your address. If you did not add it, someone holds your account: end your other sessions, change your password and remove the factor on the security page.
- **Registering and recovering a password end signed in.** After you choose your password from the link in the message, you are signed in; if you have a second factor, you give it first.

## Related

- [The hosted pages](../../architecture/hosted-pages.md#a-persons-sessions)
- [Signing an application out of a session](../../architecture/contexts/oauth.md#signing-an-application-out-of-a-session)
- [Linking from the account page](../../architecture/contexts/federation.md#linking-from-the-account-page) and [linking at a sign-in](../../architecture/contexts/federation.md#linking-at-a-sign-in)
- [Being sent to one's organization's provider](../../architecture/hosted-pages.md#being-sent-to-ones-organizations-provider)
- [Decision 0119](../../decisions/0119-the-account-pages-completed.md)
- [A person's data](../../architecture/contexts/identity.md#a-persons-data) and [Decision 0122](../../decisions/0122-a-persons-data-exported-and-erased.md)
- [Troubleshooting](troubleshooting.md)
