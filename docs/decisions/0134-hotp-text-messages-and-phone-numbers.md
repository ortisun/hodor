# Decision 0134: HOTP is a second factor whose counter only moves forward, through a look-ahead window of ten and a resynchronization by two codes in a row; a phone number is a login identifier only once a code texted to it was typed back; a code by text message is a step of the flow, off by default, never phishing-resistant, sent through a port with a Twilio adapter, a relay of the operator's and a development receiver

Status: Accepted (by the project owner's coordinator on 2026-12-05: a high level is one that requires a phishing-resistant factor; the code by text message as a sign-in alternative counts as a knowledge factor; a number moves to whoever verifies it; Twilio and the operator's relay only; administrators cannot add a number; a window of 10, resynchronization over 1000, codes living 5 minutes, limits of 60 and 10 a minute; the list of country calling codes required and empty by default). It was written for Issue-190 of [Milestone 26](../product/epics.md#milestone-26-adaptive-authentication), the third part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)).

## Context

Four requirements meet in Issue-190:

- **Requirement-Credential-03** asks for HOTP ([RFC 4226](https://www.rfc-editor.org/rfc/rfc4226)) beside TOTP. TOTP is built ([authenticator applications](../architecture/contexts/credential.md#authenticator-applications)); HOTP is not.
- **Requirement-Authentication-05** asks for one-time codes by text message, after the codes and links by email of [Decision 0036](0036-codes-and-links-by-email.md).
- **Requirement-Notification-02** asks for text messages through a pluggable provider. The [notification context](../architecture/contexts/notification.md) sends email only, through a queue the worker empties.
- **Requirement-Identity-02** asks that a phone number be a login identifier, unique per tenant, with a verification state. Today a person has a `phone_number` among their [standard claims](../architecture/contexts/identity.md#standard-claims), which someone else vouches for and which finds nobody at a sign-in.

The acceptance of the issue says: a counter never goes back; a code by text message never reaches a level the tenant marks high; a phone number is not a login identifier before it is verified; limits per number and per address apply.

What makes these choices hard:

- **An HOTP token and the server drift apart.** The counter moves on the token every time its button is pressed, and on the server only when a code is accepted. RFC 4226 asks the server to look ahead over a window it keeps small (section 7.4), to throttle guesses across sign-ins (section 7.3), and to keep the secrets where a copy of the database does not reach them (section 7.5).
- **A text message is the weakest factor Hodor would offer.** Whoever moves the number to a SIM card of their own, has the operator forward it, reads the network's signalling or runs malware on the phone reads the code. [NIST Special Publication 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html) calls authentication through the public telephone network "restricted": allowed, with the risk told to the person and another way offered. A code typed into a page is also relayed by a phishing page as easily as a password.
- **A text message costs money and reaches anyone.** A form that sends texts to any number is used to send texts to numbers that pay their owner per message received, at the tenant's expense, and to fill a stranger's phone.
- **A phone number moves between people.** Operators give a number that was given up to someone else, often within months. A number is shared in a household more often than an address is.
- **What the flow already counts.** A sign-in reaches single factor, multi-factor or phishing-resistant from the kinds of factor its methods prove ([what a sign-in must reach](../architecture/contexts/authentication.md#what-a-sign-in-must-reach)), and a tenant names its levels after one of these three requirements ([assurance levels](../architecture/contexts/tenant.md#assurance-levels)). A code by email, an alternative at the start of a sign-in, counts as the first factor, of the kind a password is.

## Decision

### HOTP

- **A second factor of the credential context, kept as TOTP is.** One HOTP token in use per person and at most one enrollment waiting. Its secret is 20 random bytes when Hodor makes it, 16 to 64 bytes when an operator imports a token's, [sealed](../security/secrets-at-rest.md) for the tenant with the purpose `credential.hotp_secret`, and never read back. HMAC-SHA-1, through the existing `HmacSha1` port; six digits, or eight for an imported token that shows eight.
- **Two ways in.** The person enrolls on the security page as for an application, the secret shown once with an `otpauth://hotp/` address whose counter is 0, and confirms with a code; or an operator imports a hardware token's secret and counter with `hodor-cli hotp import`, read from a file, never from the command line. There is no import through the administration interface: a token's secret never crosses it.
- **The counter is the next value expected, and it only moves forward.** A code is accepted when it is the code of one of the ten counters from the stored one, the look-ahead window. Accepting the code of counter `c` stores `c + 1` in one statement that changes the row only if its counter is not already past `c`, so of two requests with the same code one is accepted, and a code of a counter before the stored one is refused even if it is right.
- **Resynchronization is two codes in a row**, as RFC 4226, section 7.4, describes. A token pressed many times away from Hodor is brought back by typing two consecutive codes, searched over the next thousand counters; when they are found at `i` and `i + 1`, the counter becomes `i + 2`. The person does it at the sign-in step itself, where a token that drifted would otherwise lock them out, or on the security page. It counts as one attempt with the lockout, and records `credential.hotp_resynchronized` with how many counters were passed over.
- **A step of the built-in flow after the authenticator application**, `hotp`, conditional on multi-factor not being reached, with the recovery code as its substitute, counted with the lockout as the password is. Something the person has; it does not resist phishing; `amr` `otp`.

### Phone numbers

- **A third kind of login identifier, `phone`**, in E.164: `+`, then a digit 1 to 9, then 6 to 14 more digits. Spaces, hyphens, dots and parentheses are taken out first; no extension. A value that starts with `+` is read as a phone number at the identifier step, since neither a username nor an address can.
- **It exists only verified.** A person adds a number on their account page; a code is texted to it; the number becomes a login identifier, verified, only when that code is typed back. Nobody else adds one: not an administrator, not SCIM, not an identity provider, whose word Hodor takes for `phone_number_verified` but not for a way in. The database refuses a phone identifier without a verification time.
- **At most one per person, unique in the tenant.** When a person verifies a number another person of the tenant holds, the number moves to the one who just proved they receive its texts: it is taken from the other, who is told by email, `phone_number_removed`, and `identity.identifier_removed` is recorded with the reason `claimed_by_another`. Asking answers alike whoever holds the number, and the code goes to the number either way. The standard claim `phone_number` stays what it is and is not touched.
- **A tenant opts in, and names the countries.** Its [text message policy](../architecture/contexts/tenant.md#text-message-policy) has phone numbers off until turned on, and turning them on needs a list of country calling codes, such as `55` and `351`. A number of a country not listed is refused when it is typed, and no text goes to it.

### Codes by text message

- **Two uses, each a switch of the tenant's policy, both off by default.**
  - **As a second factor**, the step `text_message` after the password, conditional on multi-factor not being reached, placed after the security key, the authenticator application and the HOTP token, so that a person who has a stronger factor is asked for it. Something the person has; never phishing-resistant.
  - **To sign in**, the alternative `text_message_code`, taken at the very start of a sign-in, as a code by email is: the person types their number, receives a code and types it back. It counts as the first factor, of the kind a password is, for the reasons [Decision 0036](0036-codes-and-links-by-email.md) gives for the mailbox; the steps that are not required apply after it, so a person who has a security key or an application is asked for it.
- **One phone counts once.** The `text_message` step has no means in a sign-in that satisfied or carries `text_message_code`: two codes to the same phone prove one thing. A person whose only second factor is their phone therefore cannot reach multi-factor by text messages alone, and under a tenant that requires a second factor signs in with their password and the code.
- **A level the tenant marks high is never reached by a text message.** A sign-in whose only factor that the person holds is a text message reaches multi-factor at most, because a code by text message never resists phishing; a tenant marks a level high by giving it the requirement `phishing_resistant`, which only a key answering a challenge reaches. A tenant that will not let a text message count towards multi-factor at all leaves the second-factor use off.
- **A code is six digits, lives five minutes, and works once.** It is kept apart from the sign-in, as a code by email is, in `authentication.text_message_code`, as its SHA-256 with a digest of the number and the person, so a typo does not spend it. Five rejections end the sign-in; five wrong codes end a verification of a number.
- **Limits per number, per address and per tenant.** Asking is counted against the number asked about and the address the request comes from, with the tenant's lockout policy in counts of their own, as asking for a code by email is; and against a new limited endpoint, `text_message`, of [limits on requests](../architecture/contexts/tenant.md#limits-on-requests), 60 a minute for the tenant and 10 for an address unless the operator or the tenant lowers them. Every asking is counted, whoever the number belongs to, so that a limit reached tells nothing.
- **The pages warn.** Adding a number on the security page says that a text message is the weakest second factor, that whoever takes over the number receives the codes, and offers a security key or an application instead.
- **The text says what it is and where it is good.** "123456 is your code for Acme. It expires in 5 minutes. Never share it.", then a last line `@id.example.com #123456`, the form of origin-bound one-time codes, so that a browser fills the code only on Hodor's page.

### The gateway

- **A port of the notification context, `TextMessageSender`**, beside `EmailSender`. A text message is a message of the queue with the channel `text_message`, delivered by the worker within the life of its code, its variables erased once it is sent, fails or expires, as for email.
- **Two adapters and a development receiver**, in a new crate, `adapters-sms`, through the [guarded outbound client](../security/outbound-http.md):
  - `twilio`, Twilio's Programmable Messaging, with an API key of the account, a sender number or a messaging service;
  - `http`, a relay of the operator's: Hodor posts the number and the text as JSON to an HTTPS address with a bearer token, and the relay speaks to whichever provider the operator has a contract with;
  - the development stack's `text-message-receiver`, which answers as Twilio does and as a relay does, sends nothing, and shows what it was given.
- **The operator chooses one for the installation**, `HODOR_SMS_PROVIDER` and the settings of the adapter, on the worker. Without one, nothing is sent: the codes wait in the queue and expire.

## Consequences

- Migration 0198 adds `credential.hotp`, and the kind `phone` to `identity.user_identifier` with the check that a phone identifier is verified. Migration 0199 adds `authentication.text_message_code` and the channel of `notification.message`.
- A person can have a third and a fourth second factor. "Has a second factor" now holds an HOTP token, and a phone number while the tenant uses text messages as a second factor: the rules of [the last second factor](../architecture/contexts/authentication.md#the-last-second-factor), the enrollment step and recovery codes made with the first factor apply to them.
- Turning the second-factor use off while the tenant requires a second factor sends the people whose only factor was their phone to the enrollment step at their next sign-in, which is trust on first use; the console says so before its button.
- A guess of an HOTP code succeeds with a chance of ten in a million per attempt, against three for TOTP. The lockout bounds the attempts, as for every code.
- Every text message costs the tenant's operator money, and a burst of them is bounded by the tenant's limit, not prevented. The metric of texts sent lets the operator see it.
- The provider reads every number and every code Hodor sends. That is inherent in sending a text, and the threat model says so.
- A `phone_number_verified` claim and a verified phone identifier are two facts. A person's verified number does not reach UserInfo unless the claim says it.

## Alternatives considered

- **A per-level mark, "text messages do not count", on each assurance level.** Closest to the words of the acceptance. Set aside for now: the mark would follow the level into step-up, backchannel approvals and the device grant, each of which carries a requirement, not a level; the three requirements already order what a factor gives, and NIST's own ladder puts a restricted authenticator at the middle level, never at the top. It can be added later without changing what is stored.
- **A text message counted as something held when it is the alternative.** Truer to what a phone is. Set aside: after it, a security key or an application, also held, would add nothing, so a person who has one would be asked for it and still not reach multi-factor, and nobody signing in by text message could satisfy a tenant that requires a second factor. The rule that one phone counts once keeps the alternative and the step from being added together.
- **Refusing a number another person holds.** Simpler. Set aside: numbers are given again by operators, and the new holder, who proved they receive the texts, could never use their own number; the answer would also tell them that the number has an account.
- **Letting an administrator add a person's number.** What a helpdesk would like. Set aside: a number nobody proved would be a way in for whoever holds it, which is what the acceptance forbids. An administrator removes a number; the person adds one.
- **A larger look-ahead window, or none.** Fewer people would need to resynchronize with a window of fifty; with none, every press away from Hodor would lock them out. Ten keeps a guess near the chance of a TOTP code with its three steps, and two codes in a row bring back a token that drifted further.
- **Amazon Simple Notification Service and Vonage as adapters of their own.** Each has a signature scheme of its own to carry and test. Set aside until someone asks: the relay adapter reaches them, and any other provider, through a small service of the operator's.
- **Codes by a voice call.** The same weakness with a higher cost. Not built.
