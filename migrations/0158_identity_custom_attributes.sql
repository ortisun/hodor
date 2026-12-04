-- A tenant's custom attributes: the schema of typed, bounded definitions,
-- and each person's values, kept with the person.
-- See docs/architecture/contexts/identity.md, "Custom attributes", and
-- docs/decisions/0113-custom-attributes.md.

CREATE TABLE identity.attribute_definition (
    tenant_id      uuid        NOT NULL,
    name           text        NOT NULL,
    display_name   text        NOT NULL,
    type           text        NOT NULL,
    max_length     integer,
    allowed_values text[],
    minimum        bigint,
    maximum        bigint,
    required       boolean     NOT NULL,
    editable_by    text        NOT NULL,
    scim_attribute text,
    created_at     timestamptz NOT NULL,
    updated_at     timestamptz NOT NULL,
    version        integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, name),
    CONSTRAINT attribute_definition_name CHECK (name ~ '^[a-z][a-z0-9_]{0,63}$'),
    CONSTRAINT attribute_definition_name_reserved
        CHECK (name NOT IN ('status', 'kind', 'groups', 'organizations')),
    CONSTRAINT attribute_definition_display_name_length
        CHECK (char_length(display_name) BETWEEN 1 AND 100),
    CONSTRAINT attribute_definition_type CHECK (type IN ('text', 'integer', 'boolean', 'date')),
    CONSTRAINT attribute_definition_text CHECK (
        (type = 'text') = (max_length IS NOT NULL)
        AND (max_length IS NULL OR max_length BETWEEN 1 AND 200)
        AND (allowed_values IS NULL
             OR (type = 'text' AND cardinality(allowed_values) BETWEEN 1 AND 50))
    ),
    CONSTRAINT attribute_definition_integer CHECK (
        (type = 'integer' OR (minimum IS NULL AND maximum IS NULL))
        AND (minimum IS NULL OR minimum BETWEEN -9007199254740991 AND 9007199254740991)
        AND (maximum IS NULL OR maximum BETWEEN -9007199254740991 AND 9007199254740991)
        AND (minimum IS NULL OR maximum IS NULL OR minimum <= maximum)
    ),
    CONSTRAINT attribute_definition_editable_by
        CHECK (editable_by IN ('person', 'administrators')),
    CONSTRAINT attribute_definition_scim_attribute CHECK (
        scim_attribute IS NULL
        OR scim_attribute IN ('employeeNumber', 'costCenter', 'organization', 'division',
                              'department')
    ),
    CONSTRAINT attribute_definition_scim_attribute_unique UNIQUE (tenant_id, scim_attribute)
);

SELECT platform.enable_tenant_rls('identity.attribute_definition');

ALTER TABLE identity."user"
    ADD COLUMN attributes jsonb NOT NULL DEFAULT '{}',
    ADD CONSTRAINT user_attributes CHECK (
        jsonb_typeof(attributes) = 'object'
        AND (kind = 'human' OR attributes = '{}'::jsonb)
    );
