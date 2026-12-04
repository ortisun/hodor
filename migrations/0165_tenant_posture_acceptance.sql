-- Issue-171: the acceptances of a tenant's findings of the security
-- posture as known risks, one per finding, named by its check and the
-- identifier of its object. The object may be another tenant table's row,
-- a key version or the tenant itself, so there is no foreign key.
-- See docs/architecture/contexts/tenant.md, "The security posture", and
-- docs/decisions/0116-the-security-posture-completed.md.

CREATE TABLE tenant.posture_acceptance (
    tenant_id   uuid        NOT NULL,
    id          uuid        NOT NULL,
    check_name  text        NOT NULL,
    object_id   text        NOT NULL,
    reason      text        NOT NULL,
    accepted_by jsonb       NOT NULL,
    accepted_at timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id),
    -- One acceptance per finding: accepting it again replaces it.
    CONSTRAINT posture_acceptance_one_per_finding UNIQUE (tenant_id, check_name, object_id),
    CONSTRAINT posture_acceptance_check_named
        CHECK (check_name ~ '^[a-z][a-z_]{0,62}$'),
    CONSTRAINT posture_acceptance_object_length
        CHECK (char_length(object_id) BETWEEN 1 AND 200),
    CONSTRAINT posture_acceptance_reason_length
        CHECK (char_length(reason) BETWEEN 1 AND 500),
    CONSTRAINT posture_acceptance_days_bounded CHECK (
        expires_at > accepted_at AND expires_at <= accepted_at + interval '90 days'
    )
);

SELECT platform.enable_tenant_rls('tenant.posture_acceptance');
