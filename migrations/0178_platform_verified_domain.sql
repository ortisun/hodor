-- Issue-179: which tenant holds each verified name, read before any tenant
-- is known. Deliberately outside row-level security, like the directory of
-- tenants, and holding only what routing needs: no token, no setting. The
-- application can only read it; the trigger below is its only writer, so
-- its primary key keeps two tenants from holding one name, even when both
-- verify it at the same moment. See docs/architecture/contexts/tenant.md,
-- "platform.verified_domain", and docs/decisions/0123-verified-domains.md.

CREATE TABLE platform.verified_domain (
    name      text PRIMARY KEY,
    tenant_id uuid NOT NULL,
    domain_id uuid NOT NULL UNIQUE
);

GRANT SELECT ON platform.verified_domain TO hodor_app, hodor_platform;

-- Runs with the rights of the schema owner, so that the application role
-- needs no write access. A name another tenant holds is refused as a
-- violation of uniqueness, under the constraint's own name, which the
-- adapter answers as tenant.domain_taken.
CREATE FUNCTION platform.sync_verified_domain() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.status = NEW.status THEN
        RETURN NEW;
    END IF;
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        DELETE FROM platform.verified_domain
        WHERE domain_id = OLD.id AND tenant_id = OLD.tenant_id;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') AND NEW.status IN ('verified', 'failing') THEN
        INSERT INTO platform.verified_domain (name, tenant_id, domain_id)
        VALUES (NEW.name, NEW.tenant_id, NEW.id)
        ON CONFLICT (name) DO NOTHING;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'another tenant holds the domain'
                USING ERRCODE = 'unique_violation',
                      CONSTRAINT = 'verified_domain_taken';
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER verified_domain_sync
    AFTER INSERT OR UPDATE OF status OR DELETE ON tenant.domain
    FOR EACH ROW EXECUTE FUNCTION platform.sync_verified_domain();
