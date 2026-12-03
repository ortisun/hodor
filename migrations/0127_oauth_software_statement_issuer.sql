-- The issuers of software statements a tenant trusts: the `iss` their
-- statements hold, with their public keys or the address where they
-- publish them. Public keys only: nothing here is secret. See
-- docs/architecture/contexts/oauth.md, "Software statements", and
-- Decision 0085.

CREATE TABLE oauth.software_statement_issuer (
    tenant_id  uuid        NOT NULL,
    id         uuid        NOT NULL,
    issuer     text        NOT NULL,
    name       text        NOT NULL,
    -- The issuer's public keys, as JSON Web Keys; empty when they are at
    -- its address.
    keys       jsonb       NOT NULL DEFAULT '[]'::jsonb,
    jwks_uri   text,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id),
    -- An issuer is looked up by tenant and `iss` together, so a statement
    -- presented to another tenant finds nothing.
    CONSTRAINT software_statement_issuer_unique UNIQUE (tenant_id, issuer),
    CONSTRAINT software_statement_issuer_length CHECK (char_length(issuer) BETWEEN 1 AND 2000),
    CONSTRAINT software_statement_issuer_name_length CHECK (char_length(name) BETWEEN 1 AND 100),
    CONSTRAINT software_statement_issuer_keys_list CHECK (
        jsonb_typeof(keys) = 'array' AND jsonb_array_length(keys) <= 5),
    -- Keys or an address, never both and never neither.
    CONSTRAINT software_statement_issuer_keys_or_address CHECK (
        (jsonb_array_length(keys) = 0) = (jwks_uri IS NOT NULL)),
    CONSTRAINT software_statement_issuer_address_length CHECK (
        jwks_uri IS NULL OR char_length(jwks_uri) BETWEEN 1 AND 2000)
);

SELECT platform.enable_tenant_rls('oauth.software_statement_issuer');

-- The list of a tenant's issuers, newest first.
CREATE INDEX software_statement_issuer_created_idx
    ON oauth.software_statement_issuer (tenant_id, created_at DESC);
