-- Issue-186: a tenant's own host, one of its verified domains, on which
-- every address of the tenant is answered without the path prefix, under
-- an issuer of its own. One host a tenant, on a domain the tenant holds:
-- the database refuses a host whose domain is not verified or failing, and
-- refuses to make a domain unverified, or to remove it, while a host is on
-- it, so that neither the release nor the loss of a domain can forget its
-- host. See docs/architecture/contexts/tenant.md, "A tenant's host", and
-- docs/decisions/0131-a-tenants-own-host.md.

CREATE TABLE tenant.host (
    tenant_id uuid        NOT NULL,
    id        uuid        NOT NULL,
    domain_id uuid        NOT NULL,
    name      text        NOT NULL,
    made_by   jsonb       NOT NULL,
    made_at   timestamptz NOT NULL,
    version   integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT host_one_a_tenant UNIQUE (tenant_id),
    -- A domain a host is on is not removed: the host is removed first.
    CONSTRAINT host_domain FOREIGN KEY (tenant_id, domain_id)
        REFERENCES tenant.domain (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT host_name_written
        CHECK (char_length(name) BETWEEN 3 AND 253 AND name = lower(name) AND name !~ '[^a-z0-9.-]'),
    CONSTRAINT host_version_counted CHECK (version >= 0)
);

SELECT platform.enable_tenant_rls('tenant.host');

-- A host is made only on a domain of its name that the tenant holds.
CREATE FUNCTION tenant.check_host_domain() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM tenant.domain
        WHERE tenant_id = NEW.tenant_id
          AND id = NEW.domain_id
          AND name = NEW.name
          AND status IN ('verified', 'failing')
    ) THEN
        RAISE EXCEPTION 'a host is made only on a domain the tenant holds'
            USING ERRCODE = 'check_violation',
                  CONSTRAINT = 'host_domain_held';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER host_domain_held
    BEFORE INSERT OR UPDATE ON tenant.host
    FOR EACH ROW EXECUTE FUNCTION tenant.check_host_domain();

-- A domain a host is on does not become unverified: the host is removed
-- first, in the same unit of work.
CREATE FUNCTION tenant.keep_host_domain_held() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    IF NEW.status = 'unverified' AND EXISTS (
        SELECT FROM tenant.host
        WHERE tenant_id = NEW.tenant_id AND domain_id = NEW.id
    ) THEN
        RAISE EXCEPTION 'a domain a host is on stays held until the host is removed'
            USING ERRCODE = 'check_violation',
                  CONSTRAINT = 'host_domain_held';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER domain_keeps_its_host
    BEFORE UPDATE OF status ON tenant.domain
    FOR EACH ROW EXECUTE FUNCTION tenant.keep_host_domain_held();

-- Which tenant each host belongs to, read before any tenant is known, to
-- resolve a request by its host and to answer the web server in front.
-- Deliberately outside row-level security, like the directory of tenants,
-- and holding only what routing needs. The application can only read it;
-- the trigger below is its only writer. See
-- docs/architecture/contexts/tenant.md, "platform.tenant_host".
CREATE TABLE platform.tenant_host (
    name      text PRIMARY KEY,
    tenant_id uuid NOT NULL UNIQUE,
    host_id   uuid NOT NULL
);

GRANT SELECT ON platform.tenant_host TO hodor_app, hodor_platform;

CREATE FUNCTION platform.sync_tenant_host() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        DELETE FROM platform.tenant_host
        WHERE host_id = OLD.id AND tenant_id = OLD.tenant_id;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        INSERT INTO platform.tenant_host (name, tenant_id, host_id)
        VALUES (NEW.name, NEW.tenant_id, NEW.id);
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER tenant_host_sync
    AFTER INSERT OR UPDATE OR DELETE ON tenant.host
    FOR EACH ROW EXECUTE FUNCTION platform.sync_tenant_host();
