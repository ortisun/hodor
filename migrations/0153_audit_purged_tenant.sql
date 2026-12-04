-- Issue-167: a deleted tenant's audit records go with the tenant. The
-- trigger that keeps records from being changed lets through the deletes
-- of platform.purge_tenant_rows, which names the tenant it purges in a
-- setting of its own transaction, and nothing else. The application's
-- roles still have no right to delete a record, and TRUNCATE is still
-- refused. See docs/architecture/contexts/audit.md, "Append-only", and
-- docs/decisions/0110-deleting-a-tenant.md.

CREATE OR REPLACE FUNCTION audit.refuse_change() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.tenant_id::text = current_setting('hodor.purged_tenant', true) THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'audit records cannot be changed or removed'
        USING ERRCODE = 'restrict_violation';
END
$$;
