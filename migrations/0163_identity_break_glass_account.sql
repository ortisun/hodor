-- Issue-170: the marks of a tenant's break-glass accounts, persons kept for
-- the day every other way in has failed, with the uses counted since each
-- was marked. One per person at most, removed with the person. See
-- docs/architecture/contexts/identity.md, "Break-glass accounts", and
-- docs/decisions/0117-break-glass-accounts-and-support-grants.md.

CREATE TABLE identity.break_glass_account (
    tenant_id     uuid        NOT NULL,
    user_id       uuid        NOT NULL,
    reason        text        NOT NULL,
    marked_at     timestamptz NOT NULL,
    marked_by     jsonb       NOT NULL,
    uses          integer     NOT NULL DEFAULT 0,
    first_used_at timestamptz,
    last_used_at  timestamptz,
    PRIMARY KEY (tenant_id, user_id),
    FOREIGN KEY (tenant_id, user_id)
        REFERENCES identity."user" (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT break_glass_account_reason_length
        CHECK (char_length(reason) BETWEEN 1 AND 500),
    CONSTRAINT break_glass_account_marked_by_actor
        CHECK (jsonb_typeof(marked_by) = 'object' AND marked_by ? 'kind'),
    CONSTRAINT break_glass_account_uses_counted CHECK (uses >= 0),
    -- The times of use are there exactly when there was a use, in order.
    CONSTRAINT break_glass_account_uses_dated CHECK (
        (uses = 0) = (first_used_at IS NULL)
        AND (uses = 0) = (last_used_at IS NULL)
        AND (first_used_at IS NULL OR first_used_at <= last_used_at)
    )
);

SELECT platform.enable_tenant_rls('identity.break_glass_account');
