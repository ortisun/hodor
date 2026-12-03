# Decision 0107: A new password is looked up in a list of breached passwords by the first five characters of its SHA-1, or in a list file the operator gives; when the list cannot be read, the tenant chooses to refuse or to allow, and the audit log says which

Status: Proposed. It builds Issue-161 of [Milestone 20](../product/epics.md#milestone-20-limits-origins-and-breached-passwords), the first part of 0.7.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)), and [Requirement-Credential-02](../product/requirements.md).

## Context

A tenant's [password policy](../architecture/contexts/tenant.md#password-policy) has had `reject_breached`, on by default, since Milestone 1, and nothing read it. A password that appears in a public list of breached passwords is the first one an attacker tries, whatever its length: refusing it is what NIST SP 800-63B asks of a verifier, and it is the cheapest defense against credential stuffing ([Threat-General-01](../security/threat-model.md)).

The epics ask for the setting to be read at registration, at a change of password, at recovery and when an administrator sets a password; for a range query by the first five hexadecimal characters of the password's SHA-1, through the [guarded outbound client](../security/outbound-http.md), with padding; for a list file the operator gives, for installations without outbound access; and for the tenant to choose what happens when the list cannot be read, the choice recorded. Building it raised five questions:

- **Where the check sits.** A password reaches Hodor through registration, an invitation, recovery, the person's own change and an administrator. Each is a different use case of the authentication context; all of them end in the credential context.
- **What leaves the installation.** The best-known list, Have I Been Pwned's Pwned Passwords, is read by a range: the first five hexadecimal characters of the SHA-1 of the password, answered with every suffix of the list that starts with them. The size of the answer still says something about which range was asked; the service pads it with suffixes of count zero when the request asks for padding.
- **What an installation without outbound access reads.** The whole list is a file of about 40 GB: too large to read into memory.
- **What "cannot be read" means, and what follows.** A service that does not answer in time, answers with an error, or is refused by the guarded client, and a list file that cannot be opened.
- **What may be logged.** The password, obviously not. Its hash, or the five characters of the hash, are as good as a password to whoever holds a list.

## Decision

- **The check is the credential context's.** The tenant's rules, which the caller already passes with each new password, carry `reject_breached` and the tenant's choice for an unreachable list. The credential context looks the password up through a port, `BreachedPasswords`, after the rules that need nothing outside, the length and the person's own names, and before the history, so that a refused password costs no hash. Every way of giving a password goes through it: `set_password` (registration, invitations, recovery, an administrator), `change_password`, and the two checks made before a token is used up, `check_new_password` and `check_password`, the last for a person not created yet.
- **A password of the list is refused** with `credential.password_breached` (`Invalid`, `422`): "this password appears in a list of breached passwords; choose another". The answer does not say how often.
- **The installation reads one source**, chosen by the operator:
  - **The range service**, the default: `HODOR_BREACHED_PASSWORDS_RANGE_URL`, `https://api.pwnedpasswords.com/range/` when not set. Hodor sends `GET` to the address followed by the first five characters of the SHA-1, in upper case, with `Add-Padding: true` and nothing else of the person, the tenant or the password, through the guarded outbound client, with a time limit of 3 seconds. The answer's lines are `SUFFIX:COUNT`; a line of count zero is padding and never a match; the remaining 35 characters are compared in Hodor.
  - **A list file**, when `HODOR_BREACHED_PASSWORDS_FILE` names one: the SHA-1 hashes in upper-case hexadecimal, one a line, each followed or not by `:COUNT`, in ascending order, as the Pwned Passwords downloader writes them. Hodor searches it by halves, reading a few lines from the disk for each password, and never loads it. The server refuses to start when the file cannot be opened or its first line has another shape.
- **When the source cannot be read**, the tenant's `breached_unreachable` decides: `allow` (the default) accepts the password as if it were not in the list, and `refuse` refuses it with `credential.breach_check_unavailable` (`Unavailable`, `503`). Either way the event `credential.breach_check_unavailable` is recorded, naming the user when there is one and what was decided, and reaches the audit log. A check made before a token is used up records it only when it refuses; the step that stores the password records the one that allows, so that a password is recorded once.
- **Nothing of the password is logged**: not the password, not its hash, not the five characters, not the address of the request, whose path holds them. A failure is logged as the source's kind and the error's code.
- **The tenant's setting is read and changed** through `GET` and `PUT /breached-passwords` of the administration interface and `hodor-cli tenant breached-passwords`.

## Consequences

- A tenant that leaves its defaults refuses breached passwords from this version on. A person whose current password is in the list keeps it until they change it; nothing checks passwords already stored, which Hodor cannot read.
- With the default source, every new password costs a request to a service outside, of some tens of kilobytes of answer with its padding, within 3 seconds; with `allow`, an outage of the service lets breached passwords through and leaves a record of each.
- An installation without outbound access and without a file has every check unreachable, and follows each tenant's choice.
- SHA-1 is used here only because the list is keyed by it; nothing Hodor keeps depends on it.

## Alternatives considered

- **The check in the authentication context**, where each use case reads the tenant's settings. Set aside: five use cases would each have to remember it, and the credential context is where a password is judged.
- **Sending the whole hash, or the password, to the service.** Simpler. Set aside: the service would learn the password of everyone it was asked about.
- **No padding.** Smaller answers. Set aside: the size of the answer narrows which range was asked to whoever watches the connection.
- **Loading the list file into memory, or into the database.** A faster lookup. Set aside: 40 GB of memory, or of every tenant's database, for a lookup that a few reads of a sorted file answer.
- **One fixed answer when the list cannot be read.** Set aside: the epics leave it to the tenant, between a sign-up that never fails and one that never lets an unchecked password in.
