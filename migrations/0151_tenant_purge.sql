-- Issue-167: deleting a tenant. Who asked for a deletion, the record and
-- signed report of each purge, kept by the system tenant, and the one
-- function that removes a deleted tenant's rows from a tenant table.
-- See docs/architecture/contexts/tenant.md, "Deletion and the purge", and
-- docs/decisions/0110-deleting-a-tenant.md.

-- Who scheduled the deletion, as an audit record writes an actor. Kept
-- once the tenant is deleted, for the purge's report.
ALTER TABLE tenant.tenant ADD COLUMN deletion_requested_by jsonb;

-- The record of each purge: one row per purged tenant, whose tenant is the
-- system tenant, never the purged one, so that the purge never removes it.
CREATE TABLE tenant.purge (
    tenant_id             uuid        NOT NULL,
    -- The purged tenant.
    id                    uuid        NOT NULL,
    slug                  text        NOT NULL,
    deletion_requested_by jsonb       NOT NULL,
    deleted_at            timestamptz NOT NULL,
    started_at            timestamptz NOT NULL,
    finished_at           timestamptz,
    -- The rows removed so far: an object of table names and counts.
    removed               jsonb       NOT NULL DEFAULT '{}'::jsonb,
    -- The end of the tenant's audit chain when the purge began.
    audit_sequence        bigint,
    audit_hash            bytea,
    keys_held_elsewhere   text[]      NOT NULL DEFAULT '{}',
    -- The signed report, a JSON Web Signature in compact form.
    report                text,
    version               integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT purge_is_never_of_its_own_tenant CHECK (id <> tenant_id),
    CONSTRAINT purge_removed_is_an_object CHECK (jsonb_typeof(removed) = 'object'),
    CONSTRAINT purge_audit_end_is_whole CHECK (
        (audit_sequence IS NULL) = (audit_hash IS NULL)
        AND (audit_sequence IS NULL OR audit_sequence >= 1)
        AND (audit_hash IS NULL OR octet_length(audit_hash) = 32)),
    CONSTRAINT purge_report_exactly_when_finished CHECK (
        (finished_at IS NULL) = (report IS NULL))
);

SELECT platform.enable_tenant_rls('tenant.purge');
-- A report, once written, is never removed by the application.
REVOKE DELETE ON tenant.purge FROM hodor_app;

-- The deleted tenants whose purge has not finished are found by the worker.
CREATE INDEX purge_unfinished ON tenant.purge (id) WHERE finished_at IS NULL;

-- Removes every row of one deleted tenant from one tenant table, and
-- answers how many. Runs with the rights of the schema's owner, so that it
-- removes what the application role may not: key versions, the sealing
-- state, intermediates, policy bundles, the history of consents and audit
-- records. It refuses unless it is called inside the system tenant, the
-- tenant it purges is deleted in the directory and is not the system
-- tenant, and the table is a tenant table.
CREATE FUNCTION platform.purge_tenant_rows(target regclass, purged uuid) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    caller uuid := platform.current_tenant_id();
    removed bigint;
BEGIN
    IF caller IS NULL OR NOT EXISTS (
        SELECT FROM platform.tenant_directory WHERE tenant_id = caller AND slug = 'system'
    ) THEN
        RAISE EXCEPTION 'a tenant is purged only from inside the system tenant'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT EXISTS (
        SELECT FROM platform.tenant_directory
        WHERE tenant_id = purged AND status = 'deleted' AND slug <> 'system'
    ) THEN
        RAISE EXCEPTION 'only a deleted tenant is purged'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_policy WHERE polrelid = target AND polname = 'tenant_isolation'
    ) OR NOT EXISTS (
        SELECT FROM pg_attribute
        WHERE attrelid = target AND attname = 'tenant_id' AND NOT attisdropped
    ) THEN
        RAISE EXCEPTION '% is not a tenant table', target
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- The purged tenant's own policy holds while its rows are removed, and
    -- the audit trigger lets through the records of this tenant alone.
    PERFORM set_config('app.tenant_id', purged::text, true);
    PERFORM set_config('hodor.purged_tenant', purged::text, true);
    EXECUTE format('DELETE FROM %s WHERE tenant_id = $1', target) USING purged;
    GET DIAGNOSTICS removed = ROW_COUNT;
    PERFORM set_config('hodor.purged_tenant', '', true);
    PERFORM set_config('app.tenant_id', caller::text, true);
    RETURN removed;
END
$$;

REVOKE ALL ON FUNCTION platform.purge_tenant_rows(regclass, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform.purge_tenant_rows(regclass, uuid) TO hodor_app;
