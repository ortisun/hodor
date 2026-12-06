-- Issue-191: a tenant's own sign-in flow. One row a tenant says which
-- version is in force and which runs in report-only; the versions, of
-- which a final one never changes; and the history of what was put in
-- force. Sign-ins started on the built-in flow are named as it is now.
-- See docs/architecture/contexts/authentication.md, "Editing a tenant's
-- flow", and docs/decisions/0135-editing-sign-in-flows.md.

CREATE TABLE authentication.flow (
    tenant_id              uuid        NOT NULL PRIMARY KEY,
    -- Null for the built-in flow.
    in_force_version       integer,
    -- The latest run of report-only, running or ended; null when none.
    report_only_version    integer,
    report_only_started_at timestamptz,
    -- When the run ends, or ended: a run ended early ends when it was.
    report_only_until      timestamptz,
    -- Counted apart from the row's version, so that a record never
    -- refuses a change of the flow.
    report_only_records    integer     NOT NULL DEFAULT 0,
    -- Why the run ended, once its end was recorded.
    report_only_ended      text,
    next_version           integer     NOT NULL,
    changed_at             timestamptz NOT NULL,
    version                integer     NOT NULL,
    CONSTRAINT flow_report_only_whole CHECK (
        (report_only_version IS NULL) = (report_only_started_at IS NULL)
        AND (report_only_version IS NULL) = (report_only_until IS NULL)),
    CONSTRAINT flow_report_only_ended_known CHECK (
        report_only_ended IS NULL OR report_only_ended IN ('stopped', 'expired', 'published', 'full')),
    CONSTRAINT flow_records_counted CHECK (report_only_records >= 0),
    CONSTRAINT flow_next_version_counted CHECK (next_version >= 1),
    CONSTRAINT flow_version_counted CHECK (version >= 1)
);

SELECT platform.enable_tenant_rls('authentication.flow');

CREATE TABLE authentication.flow_version (
    tenant_id    uuid        NOT NULL,
    number       integer     NOT NULL,
    state        text        NOT NULL,
    document     jsonb       NOT NULL,
    -- SHA-256 of the document written in a fixed order.
    digest       bytea       NOT NULL,
    -- A number, `built-in`, or null for a document written whole.
    drafted_from text,
    -- Null for hodor-cli.
    drafted_by   uuid,
    drafted_at   timestamptz NOT NULL,
    changed_at   timestamptz NOT NULL,
    final_at     timestamptz,
    version      integer     NOT NULL,
    PRIMARY KEY (tenant_id, number),
    CONSTRAINT flow_version_state_known CHECK (state IN ('draft', 'final')),
    CONSTRAINT flow_version_final_when CHECK ((state = 'final') = (final_at IS NOT NULL)),
    CONSTRAINT flow_version_digest_is_sha256 CHECK (octet_length(digest) = 32),
    CONSTRAINT flow_version_document_is_an_object CHECK (jsonb_typeof(document) = 'object'),
    CONSTRAINT flow_version_numbered CHECK (number >= 1)
);

SELECT platform.enable_tenant_rls('authentication.flow_version');

-- A version that ran is never changed or removed, whoever asks, but for
-- the purge of its deleted tenant (migration 0151).
CREATE FUNCTION authentication.keep_final_flow_version() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    IF OLD.state = 'final'
       AND current_setting('hodor.purged_tenant', true) IS DISTINCT FROM OLD.tenant_id::text THEN
        RAISE EXCEPTION 'a final version of a flow is never changed or removed'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER flow_version_final_is_kept
    BEFORE UPDATE OR DELETE ON authentication.flow_version
    FOR EACH ROW EXECUTE FUNCTION authentication.keep_final_flow_version();

CREATE TABLE authentication.flow_publication (
    tenant_id        uuid        NOT NULL,
    sequence         integer     NOT NULL,
    -- Null for the built-in flow.
    version          integer,
    previous_version integer,
    rollback         boolean     NOT NULL,
    -- Null for hodor-cli.
    published_by     uuid,
    published_at     timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, sequence),
    CONSTRAINT flow_publication_sequenced CHECK (sequence >= 1)
);

SELECT platform.enable_tenant_rls('authentication.flow_publication');
-- Written once: the history.
REVOKE UPDATE, DELETE ON authentication.flow_publication FROM hodor_app;

-- The built-in flow was named `sign-in`; it is `built-in` now.
UPDATE authentication.transaction SET flow_name = 'built-in' WHERE flow_name = 'sign-in';
