-- Issue-187: the logos of a tenant and of its organizations, PNG files
-- Hodor decoded and wrote again, one for the tenant and one for each
-- organization at most. See docs/architecture/contexts/tenant.md, "Logos",
-- and docs/decisions/0129-a-tenants-brand.md.

CREATE TABLE tenant.logo (
    tenant_id       uuid        NOT NULL,
    id              uuid        NOT NULL,
    organization_id uuid,
    sha256          text        NOT NULL,
    png             bytea       NOT NULL,
    width           integer     NOT NULL,
    height          integer     NOT NULL,
    changed_by      jsonb       NOT NULL,
    changed_at      timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id),
    -- One logo for the tenant, whose organization is null, and one for
    -- each organization.
    CONSTRAINT logo_owner_unique UNIQUE NULLS NOT DISTINCT (tenant_id, organization_id),
    -- An organization's logo goes with the organization.
    CONSTRAINT logo_organization_exists FOREIGN KEY (tenant_id, organization_id)
        REFERENCES identity.organization (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT logo_sha256_written CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT logo_png_written CHECK (substring(png FROM 1 FOR 8) = '\x89504e470d0a1a0a'::bytea),
    CONSTRAINT logo_size_bounded CHECK (width BETWEEN 1 AND 1024 AND height BETWEEN 1 AND 1024)
);

-- A logo is served by its name.
CREATE INDEX logo_sha256_idx ON tenant.logo (tenant_id, sha256);

SELECT platform.enable_tenant_rls('tenant.logo');
