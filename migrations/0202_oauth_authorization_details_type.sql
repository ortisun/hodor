-- Issue-197: the types of authorization details of a resource server, for
-- rich authorization requests (RFC 9396), and the types each client may
-- ask for. A type is unique in its tenant, so that a detail names one
-- resource server, and goes with its resource server. See
-- docs/architecture/contexts/oauth.md, "Rich authorization requests", and
-- docs/decisions/0136-rich-authorization-requests.md.

CREATE TABLE oauth.authorization_details_type (
    tenant_id          uuid        NOT NULL,
    id                 uuid        NOT NULL,
    resource_server_id uuid        NOT NULL,
    -- What a detail's `type` holds, compared byte for byte. Never changes.
    type               text        COLLATE "C" NOT NULL,
    -- The name and summary of each language, by its tag.
    display            jsonb       NOT NULL,
    -- The schema, as the administrator gave it and Hodor checked it.
    schema             jsonb       NOT NULL,
    created_at         timestamptz NOT NULL,
    updated_at         timestamptz NOT NULL,
    version            integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT authorization_details_type_resource_server_fk
        FOREIGN KEY (tenant_id, resource_server_id)
        REFERENCES oauth.resource_server (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT authorization_details_type_unique UNIQUE (tenant_id, type),
    -- 1 to 255 printable ASCII characters without spaces.
    CONSTRAINT authorization_details_type_shape CHECK (type ~ '^[!-~]{1,255}$'),
    CONSTRAINT authorization_details_type_display_object CHECK (
        jsonb_typeof(display) = 'object' AND display ? 'en'),
    CONSTRAINT authorization_details_type_schema_object CHECK (
        jsonb_typeof(schema) = 'object' AND octet_length(schema::text) <= 32768)
);

SELECT platform.enable_tenant_rls('oauth.authorization_details_type');

-- The types of a resource server, in the order of their type.
CREATE INDEX authorization_details_type_resource_server_idx
    ON oauth.authorization_details_type (tenant_id, resource_server_id, type);

-- The types a client may ask for: at most 20, each the type of a type of
-- the tenant, which the application checks; removing a type removes it
-- from every client in the same transaction.
ALTER TABLE oauth.client
    ADD COLUMN authorization_details_types text[] COLLATE "C" NOT NULL DEFAULT '{}',
    ADD CONSTRAINT client_authorization_details_types_count CHECK (
        cardinality(authorization_details_types) <= 20);
