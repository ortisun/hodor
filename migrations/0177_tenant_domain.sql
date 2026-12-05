-- Issue-179: the domains a tenant claims and proves with a DNS TXT record.
-- The token is published in DNS, so it is no secret, and is kept as
-- written. See docs/architecture/contexts/tenant.md, "Verified domains",
-- and docs/decisions/0123-verified-domains.md.

CREATE TABLE tenant.domain (
    tenant_id     uuid        NOT NULL,
    id            uuid        NOT NULL,
    name          text        NOT NULL,
    token         text        NOT NULL,
    status        text        NOT NULL,
    claimed_by    jsonb       NOT NULL,
    claimed_at    timestamptz NOT NULL,
    verified_at   timestamptz,
    checked_at    timestamptz,
    check_outcome text,
    failing_since timestamptz,
    lookup_failing_since timestamptz,
    lost_at       timestamptz,
    next_check_at timestamptz,
    leased_until  timestamptz,
    version       integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT domain_name_unique UNIQUE (tenant_id, name),
    CONSTRAINT domain_name_written
        CHECK (char_length(name) BETWEEN 3 AND 253 AND name = lower(name) AND name !~ '[^a-z0-9.-]'),
    CONSTRAINT domain_token_written CHECK (token ~ '^[A-Za-z0-9_-]{43}$'),
    CONSTRAINT domain_status_known CHECK (status IN ('unverified', 'verified', 'failing')),
    CONSTRAINT domain_check_whole CHECK ((checked_at IS NULL) = (check_outcome IS NULL)),
    CONSTRAINT domain_check_outcome_known CHECK (
        check_outcome IS NULL
        OR check_outcome IN ('found', 'record_missing', 'record_mismatch', 'lookup_failed')
    ),
    -- A domain held was proved once; only a held one is checked again.
    CONSTRAINT domain_held_was_verified
        CHECK (status = 'unverified' OR verified_at IS NOT NULL),
    CONSTRAINT domain_checked_when_held
        CHECK ((status <> 'unverified') = (next_check_at IS NOT NULL)),
    -- Failing since a moment while failing, and after a loss until it is
    -- verified again; lost only while unverified.
    CONSTRAINT domain_lost_while_unverified
        CHECK (lost_at IS NULL OR status = 'unverified'),
    CONSTRAINT domain_failing_since_fits
        CHECK ((status = 'failing' OR lost_at IS NOT NULL) = (failing_since IS NOT NULL)),
    -- A failed lookup never changes the state: a held domain whose last
    -- lookup failed says since when its lookups fail.
    CONSTRAINT domain_lookup_failing_since_fits CHECK (
        (lookup_failing_since IS NOT NULL)
        = (status <> 'unverified' AND check_outcome IS NOT DISTINCT FROM 'lookup_failed')
    ),
    CONSTRAINT domain_version_counted CHECK (version >= 0)
);

-- The worker's search for the domains whose check is due.
CREATE INDEX domain_due_idx ON tenant.domain (next_check_at) WHERE next_check_at IS NOT NULL;

SELECT platform.enable_tenant_rls('tenant.domain');
