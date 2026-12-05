-- Issue-177: erasing a person removes the history of their consents, which
-- the application's role may not change (0046). One function, owned by the
-- schema's owner, removes the rows of one person of the tenant of the
-- transaction and nothing else. See
-- docs/architecture/contexts/identity.md, "Erasure", and Decision 0122.

CREATE FUNCTION oauth.erase_consent_history(person uuid)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    tenant uuid := platform.current_tenant_id();
    removed bigint;
BEGIN
    IF tenant IS NULL THEN
        RAISE EXCEPTION 'a history is erased only inside its tenant'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    DELETE FROM oauth.consent_history
     WHERE tenant_id = tenant AND user_id = person;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END
$$;

REVOKE ALL ON FUNCTION oauth.erase_consent_history(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION oauth.erase_consent_history(uuid) TO hodor_app;
