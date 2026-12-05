-- Issue-170: the support grants asked of a tenant, each a row of the
-- tenant it reaches, never of the system tenant that asked. A platform
-- administrator is named by their identifier in the system tenant, which
-- is no user of this one, so there is no foreign key to identity."user".
-- See docs/architecture/contexts/tenant.md, "Support grants", and
-- docs/decisions/0117-break-glass-accounts-and-support-grants.md.

CREATE TABLE tenant.support_grant (
    tenant_id    uuid        NOT NULL,
    id           uuid        NOT NULL,
    requested_by uuid        NOT NULL,
    requester    text        NOT NULL,
    reason       text        NOT NULL,
    scope        text[]      NOT NULL,
    minutes      integer     NOT NULL,
    requested_at timestamptz NOT NULL,
    status       text        NOT NULL,
    answered_by  jsonb,
    answered_at  timestamptz,
    expires_at   timestamptz NOT NULL,
    ended_by     jsonb,
    ended_at     timestamptz,
    version      integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT support_grant_requester_length CHECK (char_length(requester) <= 320),
    CONSTRAINT support_grant_reason_length CHECK (char_length(reason) BETWEEN 1 AND 1000),
    CONSTRAINT support_grant_scope_size
        CHECK (cardinality(scope) BETWEEN 1 AND 20 AND array_position(scope, NULL) IS NULL),
    CONSTRAINT support_grant_minutes_bounded CHECK (minutes BETWEEN 15 AND 480),
    CONSTRAINT support_grant_status_known
        CHECK (status IN ('requested', 'approved', 'denied', 'ended')),
    -- A grant is answered at most once, and ended at most once.
    CONSTRAINT support_grant_answer_whole
        CHECK ((answered_by IS NULL) = (answered_at IS NULL)),
    CONSTRAINT support_grant_end_whole
        CHECK ((ended_by IS NULL) = (ended_at IS NULL)),
    CONSTRAINT support_grant_status_fits_answer CHECK (
        (status = 'requested' AND answered_at IS NULL AND ended_at IS NULL)
        OR (status IN ('approved', 'denied') AND answered_at IS NOT NULL AND ended_at IS NULL)
        OR (status = 'ended' AND ended_at IS NOT NULL)
    ),
    CONSTRAINT support_grant_times_ordered CHECK (
        requested_at < expires_at
        AND (answered_at IS NULL OR requested_at <= answered_at)
        AND (ended_at IS NULL OR requested_at <= ended_at)
    ),
    CONSTRAINT support_grant_version_counted CHECK (version >= 0)
);

-- The listing of a tenant's grants, newest first.
CREATE INDEX support_grant_by_time_idx ON tenant.support_grant (tenant_id, requested_at DESC);

SELECT platform.enable_tenant_rls('tenant.support_grant');
