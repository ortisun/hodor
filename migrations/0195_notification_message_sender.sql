-- Issue-188: the address a tenant's messages come from, at most one per
-- tenant, on a domain the tenant holds verified. See
-- docs/architecture/contexts/notification.md, "The sender", and
-- docs/decisions/0132-a-tenants-messages.md.

CREATE TABLE notification.message_sender (
    tenant_id    uuid        NOT NULL,
    display_name text        NOT NULL,
    address      text        NOT NULL,
    changed_by   jsonb       NOT NULL,
    changed_at   timestamptz NOT NULL,
    PRIMARY KEY (tenant_id),
    CONSTRAINT message_sender_display_name_bounded
        CHECK (char_length(display_name) BETWEEN 1 AND 100),
    CONSTRAINT message_sender_address_written
        CHECK (address ~ '^[^@\s]{1,64}@[a-z0-9.-]+$')
);

SELECT platform.enable_tenant_rls('notification.message_sender');
