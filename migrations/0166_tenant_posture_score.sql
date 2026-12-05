-- Issue-171: the score of the security posture of each day of a tenant,
-- the last computation of that day, kept for the trend of 30 days.
-- See docs/architecture/contexts/tenant.md, "The score of each day".

CREATE TABLE tenant.posture_score (
    tenant_id   uuid        NOT NULL,
    day         date        NOT NULL,
    score       smallint    NOT NULL,
    high        integer     NOT NULL,
    medium      integer     NOT NULL,
    low         integer     NOT NULL,
    accepted    integer     NOT NULL,
    failing     text[]      NOT NULL,
    computed_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, day),
    CONSTRAINT posture_score_bounded CHECK (score BETWEEN 0 AND 100),
    CONSTRAINT posture_score_counted
        CHECK (high >= 0 AND medium >= 0 AND low >= 0 AND accepted >= 0),
    CONSTRAINT posture_score_failing_named
        CHECK (cardinality(failing) <= 64 AND array_position(failing, NULL) IS NULL),
    CONSTRAINT posture_score_of_its_day
        CHECK ((computed_at AT TIME ZONE 'UTC')::date = day)
);

SELECT platform.enable_tenant_rls('tenant.posture_score');
