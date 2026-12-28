# Give people custom attributes

Keep facts of your own about the people of a tenant, such as their department, an employee number or whether they are a contractor, checked against a schema you define. Then put them in tokens with a claim mapper, let a condition of a role compare them, and let SCIM, an identity provider or the person fill them in.

## Before you begin

- The permission `users:write`, which the role `tenant_administrator` holds, in the console or with a token of the administration interface ([the first administrator](../../api/admin-api.md#the-first-administrator)); or `hodor-cli` with `HODOR_DATABASE_URL`.
- Decide for each attribute who keeps it. An attribute that grants anything, through a condition or a token, is one only administrators edit, which is the default ([the threat it answers](../../security/threat-model.md#people-and-their-attributes)).

## To define an attribute

Each attribute has a name that never changes, a type that never changes, and bounds ([the schema](../../architecture/contexts/identity.md#the-schema)).

#### With the administration console

1. Under **Directory**, choose **Custom attributes**, then **Define an attribute**.
2. Give its **Name**, **Display name** and **Type**, then its bounds: for a text the most characters and the **Allowed values**, one a line; for an integer the least and the most.
3. Choose whether it is **Required**, who may edit it, **Administrators only** or **The person too**, and its **SCIM attribute** if SCIM sets it.
4. Choose **Define attribute**.

To change one, choose it in the table, then **Change**; the name and the type cannot change. To remove one, choose **Remove** and type its name: every person's value of it goes with it, after a sign-in of the last five minutes.

#### With hodor-cli

```bash
hodor-cli attribute define --tenant acme --name department --type text \
  --display-name Department --allowed-value Sales --allowed-value Support --allowed-value Engineering \
  --required --scim-attribute department
hodor-cli attribute define --tenant acme --name pronouns --type text --max-length 40 --editable-by person
```

```text
defined department text
defined pronouns text
```

#### With the administration interface

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/custom-attributes/department \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"type": "text", "display_name": "Department", "allowed_values": ["Sales", "Support", "Engineering"], "required": true, "scim_attribute": "department"}'
```

The answer is `201` with the attribute. Sending it again with other bounds replaces it, with the `ETag` of its read in `If-Match`; a bound that would leave out a value someone holds is refused with `409` and `identity.attribute_values_out_of_bounds`, which says how many people hold one.

## To set a person's attributes

#### With the administration console

1. Under **Directory**, choose **Users**, then the person.
2. Under **Custom attributes**, choose **Change**. Each attribute of the schema has a field of its type; a required one is marked.
3. Fill in the values, leave a field empty to remove a value, and choose **Save attributes**.

A person's **Standard claims**, such as their given name or address, are changed the same way, from **Change** under **Standard claims**.

#### With hodor-cli

```bash
hodor-cli user attributes --tenant acme --user ana@example.com --set department=Sales --set pronouns=she/her
```

```text
department Sales
pronouns she/her
```

#### With the administration interface

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/users/0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a/attributes \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"department": "Sales", "pronouns": "she/her"}'
```

The body replaces every value: an attribute left out is removed, and a required one left out is refused with `identity.attribute_required`. A value that breaks its attribute is refused with `422` and `identity.attribute_invalid`; the message names the attribute, never the value.

#### By the person

A person sees every attribute on `/account/attributes` of the tenant's pages, and changes those editable by `person`. Asking to change any other is refused, whatever the page sends.

#### By SCIM or an identity provider

- An attribute whose definition names a SCIM attribute, here `department`, is set whenever SCIM sets `department` of the enterprise extension ([how](../../architecture/contexts/provisioning.md#custom-attributes-through-the-enterprise-extension)).
- An identity provider gives the attributes its `custom_attributes` name, such as `{"department": "departmentNumber"}`, to a person it creates at their first sign-in ([how](../../architecture/contexts/federation.md#custom-attributes-from-a-provider)). With `hodor-cli provider add`, pass `--custom-attribute department=departmentNumber`.

## To put an attribute in a token

Add a [claim mapper](../../api/admin-api.md#claim-mappers) to the client whose tokens need it:

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/clients/0193f1d0-…/claim-mappers \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"claim": "department", "targets": ["id_token"], "source": {"kind": "custom_attribute", "attribute": "department"}}'
```

The next ID token of a person with a department carries `"department": "Sales"`. A person without one gets no claim.

## To decide by an attribute

A condition of a role reads it as `subject.attributes.<name>` ([conditions](../../architecture/contexts/authorization.md#conditions)):

```text
has(subject.attributes.department) && subject.attributes.department == resource.attributes.department
```

## What changes

- The person's read, `GET /users/{user_id}`, shows `attributes`. The audit log records `identity.attributes_changed` with the person's identifier, and never a value: neither does any other event, log or record of decisions.
- Removing an attribute, `hodor-cli attribute remove` or `DELETE /custom-attributes/{name}`, removes every person's value of it at once.

## Related

- [Custom attributes](../../architecture/contexts/identity.md#custom-attributes), the specification
- [Decision 0113](../../decisions/0113-custom-attributes.md), why they are built this way
- [The administration interface](../../api/admin-api.md#custom-attributes)
