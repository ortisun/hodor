-- Issue-191: what a version in report-only would have asked of each
-- sign-in, beside what was asked. Kept 30 days after its run ended, and
-- removed when the person is erased. See
-- docs/architecture/contexts/authentication.md, "Report-only".

CREATE TABLE authentication.flow_report (
    tenant_id              uuid        NOT NULL,
    id                     uuid        NOT NULL,
    report_only_version    integer     NOT NULL,
    report_only_started_at timestamptz NOT NULL,
    -- Null for the built-in flow.
    in_force_version       integer,
    -- The sign-in; deliberately not a foreign key.
    transaction_id         uuid        NOT NULL,
    user_id                uuid        NOT NULL,
    application_id         uuid,
    step_up                boolean     NOT NULL,
    ended                  text        NOT NULL,
    asked                  text[]      NOT NULL,
    would_ask              text[]      NOT NULL,
    would_complete         boolean     NOT NULL,
    comparison             text        NOT NULL,
    recorded_at            timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT flow_report_ended_known CHECK (ended IN ('completed', 'failed')),
    CONSTRAINT flow_report_comparison_known CHECK (
        comparison IN ('same', 'asks_more', 'asks_less', 'asks_otherwise', 'cannot_complete'))
);

SELECT platform.enable_tenant_rls('authentication.flow_report');

-- The records of a run, newest first, and their summary.
CREATE INDEX flow_report_run
    ON authentication.flow_report (tenant_id, report_only_version, report_only_started_at, id DESC);
-- Erasing a person.
CREATE INDEX flow_report_user ON authentication.flow_report (tenant_id, user_id);
