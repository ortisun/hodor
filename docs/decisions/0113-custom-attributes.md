# Decision 0113: A tenant's custom attributes are a schema of typed, bounded definitions in the identity context, whose values a person keeps beside their standard claims; the person edits only those the schema lets them, SCIM and providers set those mapped to them, and claim mappers and conditions read them by name, never recorded anywhere

Status: Proposed. It builds Issue-165 of [Milestone 21](../product/epics.md#milestone-21-the-administration-interface-completed), the second part of 0.7.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)), and completes Requirement-Identity-04 with [Decision 0065](0065-where-the-standard-claims-come-from.md).

## Context

Requirement-Identity-04 asks for a profile with the standard claims of OpenID Connect and custom attributes validated by a tenant's schema. The standard claims were built in Issue-123. A tenant's own facts about its people, a department, an employee number, whether someone is a contractor, had no place: SCIM kept the five attributes of its enterprise extension in its own table, where nothing else could read them, and a provider's other claims were dropped. Claim mappers, providers, directories, SCIM and the conditions of the native engine all need to read or write the same values ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md#context)).

Building it raised these questions:

- **Where values are kept.** A table of values, one row per person and attribute, or a column of the person.
- **What a value may be.** Free JSON is easy to accept and impossible to bound: a claim mapper must know the largest value it can write, and a condition must know what it compares.
- **Who may set what.** A person who could change an attribute a condition trusts, a clearance level, would grant themselves access. A required attribute that the person cannot set must not lock the person out of changing the rest.
- **What a change of the schema does to the values held.** A bound narrowed below a value someone holds leaves a value that breaks the schema.
- **How SCIM and providers reach the attributes.** Neither knows the tenant's names.
- **How mappers and conditions name them**, beside what Hodor already resolves of a subject: `status`, `kind`, `groups` and `organizations`.
- **What records them.** The record of decisions stores the subject's attributes the engine was given.

## Decision

- **The schema is a list of definitions in the identity context**, at most 50 per tenant, in `identity.attribute_definition`. A definition has a name that never changes, a display name, a type that never changes, the bounds of its type, whether it is required, who may edit it and, optionally, the attribute of SCIM's enterprise extension that sets it.
- **Four types, each bounded**: `text`, at most 200 characters and 200 unless the definition says less, optionally limited to a list of at most 50 allowed values; `integer`, within plus or minus 2<sup>53</sup> − 1 so that every JSON reader holds it exactly, optionally between a minimum and a maximum; `boolean`; and `date`, a day of the calendar written `YYYY-MM-DD`. The largest value of any attribute, as JSON writes it, is therefore 802 bytes, whatever the schema says.
- **A person's values are a column of the person**, `attributes` of `identity."user"`, a JSON object from a name to a value. They are part of the user aggregate: loaded and stored with it, under its version, erased when it is marked Deleted, and shown in its read, so that the read's tag changes when they do.
- **A value that breaks its definition refuses the whole change**, naming the attribute and never the value: `identity.attribute_invalid`, and `identity.attribute_unknown` for a name the schema does not have. A workload has none.
- **Who edits what**: an attribute is editable by `person`, the person and administrators, or by `administrators` only, which is the default. The person's own change on the account page names only attributes they may edit, and is refused with `identity.attribute_not_editable` for any other, so that the server refuses what the page would not offer. An administrator's change, through the interface or `hodor-cli`, replaces every value.
- **Required is checked on the change that may set it**: an administrator's change must leave every required attribute with a value, the person's every required attribute they may edit. A person created without their attributes is refused nothing for lacking them, and neither SCIM nor a provider is held to it: they set what they have.
- **A change of the schema never leaves a value that breaks it.** The type never changes. Narrowing a bound that a value held breaks is refused with `identity.attribute_values_out_of_bounds`, naming the attribute and how many people hold such a value; the administrator changes those values first. Removing a definition removes every person's value of it, in the same unit of work. Changes of the schema are taken one at a time per tenant, and a change of a person's values reads the definitions it checks under a shared lock, so a narrowing and a new value never cross.
- **SCIM sets an attribute through the enterprise extension**: a definition may name one of `employeeNumber`, `costCenter`, `organization`, `division` and `department`, each named by at most one definition. Whenever SCIM sets or clears that attribute, the person's value is set or cleared too, in the same unit of work, read from text by the definition's type; a value that breaks it refuses the request with `400` and `invalidValue`, naming the attribute. The provisioning context keeps its own copy of the enterprise attributes as before, which is what SCIM reads back.
- **A provider sets the attributes its administrator maps**: every provider gains `custom_attributes`, an object from an attribute's name to the provider's claim or attribute that gives it. They are taken at the first sign-in, with the standard claims and as leniently: what breaks the schema, or names an attribute the schema does not have, is left out.
- **Claim mappers read an attribute with the source `custom_attribute`**, whose largest value counts as 802 bytes, the largest of any attribute, so that no change of the schema can make a client's mappers cross their bound. A mapper names an attribute by its name; while the schema has no such attribute, or the person no value, it writes nothing. Neither a mapper nor a provider's mapping is checked against the schema when it is saved: the schema can change after, and the outcome is the same, nothing written.
- **Conditions read an attribute as `subject.attributes.<name>`**, beside what Hodor resolves; the names `status`, `kind`, `groups` and `organizations` cannot be defined. Open Policy Agent is given them in the same place.
- **No event, log, error message or record of decisions carries a value.** `identity.attributes_changed` carries the person's identifier; the definitions' events carry the name of the attribute. The record of decisions keeps of a subject only what Hodor resolves of its own, and never a custom attribute, whatever the tenant's masks say.

## Consequences

- One value, kept in one place, is what the account page shows, SCIM sets, a provider fills in, a mapper writes into a token and a condition compares.
- A tenant can make an attribute that a condition trusts, `clearance`, safe from its people, and one its people keep, `pronouns`, theirs.
- Values travel with the person: the read of a user, the export of a person's data (Issue-177) and the erasure of a Deleted person need nothing more. Removing a definition writes every person who held a value, a cost an administrator's rare change carries easily.
- An attribute's name in a mapper or a provider's mapping that the schema does not have writes nothing, silently: a misspelt name is found by reading a token, not when it is saved.
- An attribute Hodor later resolves of a subject itself would collide with a name a tenant defined; it would be added to the names that cannot be defined, and the changelog would say so.
- A record of decisions no longer holds what the tenant's subject attributes were when it decided: an administrator reads the person's values as they are now.
- Values set by a provider are not brought up to date at later sign-ins: that comes with the provider's other claims, in Milestone 24.
