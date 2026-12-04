-- Issue-166: the audit log kept for the tenant's time. Records are cut
-- from the start of a tenant's chain only through audit.cut_chain, which
-- never removes a record younger than the tenant's own retention or than
-- 30 days, and records the anchor the chain is then verified from. The
-- trigger that refuses every change lets through the removals the function
-- names in its own transaction, beside those of the purge of a deleted
-- tenant (Issue-167, migration 0153), and nothing else. See
-- docs/architecture/contexts/audit.md, "Retention and the anchor", and
-- docs/decisions/0112-the-audit-log-searched-kept-and-exported.md.

-- Where retention cut each chain: the last record removed.
CREATE TABLE audit.chain_anchor (
    tenant_id uuid        NOT NULL,
    sequence  bigint      NOT NULL,
    hash      bytea       NOT NULL,
    removed   bigint      NOT NULL,
    cut_at    timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, sequence),
    CONSTRAINT chain_anchor_sequence_positive CHECK (sequence >= 1),
    CONSTRAINT chain_anchor_hash_is_sha256 CHECK (octet_length(hash) = 32),
    CONSTRAINT chain_anchor_removed_positive CHECK (removed >= 1)
);

SELECT platform.enable_tenant_rls('audit.chain_anchor');
-- Only the cut function writes an anchor, and nothing removes one but the
-- purge of a deleted tenant.
REVOKE INSERT, UPDATE, DELETE ON audit.chain_anchor FROM hodor_app, hodor_platform;

-- Refuses every change of a record or an anchor, but for two removals,
-- each named by a function owned by the schema's owner in a setting of its
-- own transaction: the purge of a deleted tenant, which names the tenant
-- (Issue-167), and the cut of retention, which names the tenant and the
-- last sequence it removes, of records only (Issue-166). The application's
-- roles have no right to remove a record or an anchor, so the settings
-- mean nothing to them.
CREATE OR REPLACE FUNCTION audit.refuse_change() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    cut text := current_setting('hodor.audit_cut', true);
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.tenant_id::text = current_setting('hodor.purged_tenant', true) THEN
            RETURN OLD;
        END IF;
        IF TG_TABLE_NAME = 'record'
            AND cut IS NOT NULL
            AND cut <> ''
            AND OLD.tenant_id::text = split_part(cut, ':', 1)
            AND OLD.sequence <= split_part(cut, ':', 2)::bigint
        THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'audit records cannot be changed or removed'
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER chain_anchor_is_append_only
    BEFORE UPDATE OR DELETE ON audit.chain_anchor
    FOR EACH ROW EXECUTE FUNCTION audit.refuse_change();

CREATE TRIGGER chain_anchor_is_never_emptied
    BEFORE TRUNCATE ON audit.chain_anchor
    FOR EACH STATEMENT EXECUTE FUNCTION audit.refuse_change();

-- Cuts the start of the calling tenant's chain: removes the longest run of
-- records from its first that were all recorded before `before`, moved
-- back to the tenant's own retention, at most `most` of them; records the
-- anchor; and answers it. Refuses outside a tenant, and for a tenant that
-- keeps its records forever or for less than 30 days.
CREATE FUNCTION audit.cut_chain(before timestamptz, most integer)
RETURNS TABLE (through_sequence bigint, through_hash bytea, removed bigint, cut_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    tenant uuid := platform.current_tenant_id();
    days integer;
    limit_at timestamptz;
    first_kept bigint;
    last_kept bigint;
    first_young bigint;
    last_removed bigint;
    last_hash bytea;
    count_removed bigint;
BEGIN
    IF tenant IS NULL THEN
        RAISE EXCEPTION 'a chain is cut only inside its tenant'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF most IS NULL OR most < 1 OR before IS NULL THEN
        RAISE EXCEPTION 'a cut removes at least one record before a moment'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT (t.settings -> 'retention' ->> 'audit_records_days')::integer
        INTO days
        FROM tenant.tenant AS t
        WHERE t.id = tenant;
    IF days IS NULL OR days < 30 THEN
        RAISE EXCEPTION 'the tenant keeps its audit records forever, or for less than 30 days'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    limit_at := least(before, now() - make_interval(days => days));

    -- Appends and other cuts of this tenant wait here.
    PERFORM 1 FROM audit.chain_head AS head WHERE head.tenant_id = tenant FOR UPDATE;

    SELECT min(r.sequence), max(r.sequence) INTO first_kept, last_kept
        FROM audit.record AS r WHERE r.tenant_id = tenant;
    IF first_kept IS NULL THEN
        RETURN;
    END IF;
    SELECT min(r.sequence) INTO first_young
        FROM audit.record AS r
        WHERE r.tenant_id = tenant AND r.recorded_at >= limit_at;
    last_removed := least(coalesce(first_young - 1, last_kept), first_kept + most - 1);
    IF last_removed < first_kept THEN
        RETURN;
    END IF;
    SELECT r.hash INTO last_hash
        FROM audit.record AS r
        WHERE r.tenant_id = tenant AND r.sequence = last_removed;

    PERFORM set_config('hodor.audit_cut', tenant::text || ':' || last_removed::text, true);
    DELETE FROM audit.record AS r WHERE r.tenant_id = tenant AND r.sequence <= last_removed;
    GET DIAGNOSTICS count_removed = ROW_COUNT;
    PERFORM set_config('hodor.audit_cut', '', true);

    INSERT INTO audit.chain_anchor (tenant_id, sequence, hash, removed, cut_at)
        VALUES (tenant, last_removed, last_hash, count_removed, now());
    RETURN QUERY SELECT last_removed, last_hash, count_removed, now();
END
$$;

REVOKE ALL ON FUNCTION audit.cut_chain(timestamptz, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.cut_chain(timestamptz, integer) TO hodor_app;
