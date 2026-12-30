-- Issue-183: the link that waits, at a sign-in, for the person to prove the
-- account whose address the provider vouched for. One per sign-in, taken
-- once when it completes, and removed by the worker once expired. See
-- docs/architecture/contexts/federation.md, "Linking at a sign-in", and
-- docs/decisions/0127-linking-with-proof-of-control.md.

CREATE TABLE federation.pending_link (
    tenant_id      uuid        NOT NULL,
    -- A sign-in in progress of the authentication context; deliberately
    -- not a foreign key.
    transaction_id uuid        NOT NULL,
    provider_id    uuid        NOT NULL,
    -- The provider's own identifier for the person. Compared exactly.
    subject        text        NOT NULL COLLATE "C",
    -- The account the person is to prove, a user of the identity context;
    -- deliberately not a foreign key.
    user_id        uuid        NOT NULL,
    expires_at     timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, transaction_id),
    -- A pending link names a provider of the same tenant.
    CONSTRAINT pending_link_provider_fk
        FOREIGN KEY (tenant_id, provider_id)
        REFERENCES federation.identity_provider (tenant_id, id),
    CONSTRAINT pending_link_subject_length
        CHECK (char_length(subject) BETWEEN 1 AND 255)
);

SELECT platform.enable_tenant_rls('federation.pending_link');

-- What the worker removes once expired; and what the erasure of a person
-- removes.
CREATE INDEX pending_link_expiry_idx ON federation.pending_link (expires_at);
CREATE INDEX pending_link_user_idx ON federation.pending_link (tenant_id, user_id);
