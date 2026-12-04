# Manage your own account: sessions, applications, agreements and linked identities

This page is for a person of a tenant. On the account pages you see where you are signed in and which applications use each of those sessions, sign one application out or end a session, read what you agreed to and withdraw it, link the identity you have at another provider, and choose the language and appearance of the pages.

## Before you begin

- Be signed in to the tenant: open `/t/<tenant>/account`.
- Linking or unlinking an identity needs a sign-in of the last five minutes. The page asks you to sign in again otherwise, and brings you back.

## To see your sessions and their applications

1. On the account page, choose **Your sessions and their applications**.
2. Each session shows its device, such as "Firefox on Linux", the address it started from, when it started and when it was last used. The one marked **This browser** is the one you are using.
3. Under each session are the applications you signed in to with it.

A session you do not recognize is one to end, and then change your password from the security page.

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

## To unlink an identity

1. On the same page, choose **Unlink** beside it. Sign in again first if the page asks.

You cannot unlink your last way in: when you have no password, no passkey and no other linked identity, the page says so. Set a password first, with **Forgot your password?** on the sign-in page, or link another identity.

## To choose the language and appearance

At the bottom of every page, choose **Language** and **Appearance**. The pages change at once and remember your choice in this browser, for every tenant of this address. Until you choose, they follow your browser's language and your device's light or dark setting.

## What else you are told

- **A second factor added** to your account, an authenticator application, a security key or a passkey, sends a message to your address. If you did not add it, someone holds your account: end your other sessions, change your password and remove the factor on the security page.
- **Registering and recovering a password end signed in.** After you choose your password from the link in the message, you are signed in; if you have a second factor, you give it first.

## Related

- [The hosted pages](../../architecture/hosted-pages.md#a-persons-sessions)
- [Signing an application out of a session](../../architecture/contexts/oauth.md#signing-an-application-out-of-a-session)
- [Linking from the account page](../../architecture/contexts/federation.md#linking-from-the-account-page)
- [Decision 0119](../../decisions/0119-the-account-pages-completed.md)
- [Troubleshooting](troubleshooting.md)
