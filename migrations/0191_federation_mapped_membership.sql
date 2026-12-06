-- Issue-184: the groups a provider's mappings gave a person, one row for
-- each, so that a provider takes away only what it gave. See
-- docs/architecture/contexts/federation.md, "Groups from a provider", and
-- docs/decisions/0130-providers-lifecycle-and-what-they-say.md.

CREATE TABLE federation.mapped_membership (
    tenant_id   uuid        NOT NULL,
    provider_id uuid        NOT NULL,
    -- A user of the identity context; deliberately not a foreign key.
    user_id     uuid        NOT NULL,
    -- A group of the identity context; deliberately not a foreign key.
    group_id    uuid        NOT NULL,
    given_at    timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, provider_id, user_id, group_id),
    -- A record names a provider of the same tenant.
    CONSTRAINT mapped_membership_provider_fk
        FOREIGN KEY (tenant_id, provider_id)
        REFERENCES federation.identity_provider (tenant_id, id)
);

SELECT platform.enable_tenant_rls('federation.mapped_membership');

-- A person's rows, when they sign in, unlink or are erased.
CREATE INDEX mapped_membership_user_idx
    ON federation.mapped_membership (tenant_id, user_id);
