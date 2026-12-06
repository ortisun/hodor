-- Issue-196: the issuers of assertions a tenant trusts for the JWT bearer
-- grant (RFC 7523, section 2.1), the clients each lists and the subjects
-- each binds to a workload; and, on the register of access tokens, the
-- issuer whose assertion a token was issued for, so that removing the
-- issuer removes the records of its tokens. Public keys only: nothing here
-- is secret. See docs/architecture/contexts/oauth.md, "The JWT bearer
-- grant", and docs/decisions/0133-the-jwt-bearer-grant.md.

CREATE TABLE oauth.assertion_issuer (
    tenant_id            uuid        NOT NULL,
    id                   uuid        NOT NULL,
    -- The `iss` its assertions hold, compared byte for byte.
    issuer               text        COLLATE "C" NOT NULL,
    name                 text        NOT NULL,
    -- The issuer's public keys, as JSON Web Keys; empty when they are at
    -- its address.
    keys                 jsonb       NOT NULL DEFAULT '[]'::jsonb,
    jwks_uri             text,
    algorithms           text[]      NOT NULL,
    scopes               text[]      NOT NULL,
    max_lifetime_seconds integer     NOT NULL,
    subject_rule         text        NOT NULL,
    -- The identity provider of `linked_identity`. Not a reference: contexts
    -- do not reference each other's tables.
    identity_provider_id uuid,
    created_at           timestamptz NOT NULL,
    updated_at           timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id),
    -- An issuer is looked up by tenant and `iss` together, so an assertion
    -- presented to another tenant finds nothing.
    CONSTRAINT assertion_issuer_unique UNIQUE (tenant_id, issuer),
    CONSTRAINT assertion_issuer_length CHECK (char_length(issuer) BETWEEN 1 AND 2000),
    CONSTRAINT assertion_issuer_name_length CHECK (char_length(name) BETWEEN 1 AND 100),
    CONSTRAINT assertion_issuer_keys_list CHECK (
        jsonb_typeof(keys) = 'array' AND jsonb_array_length(keys) <= 5),
    -- Keys or an address, never both and never neither.
    CONSTRAINT assertion_issuer_keys_or_address CHECK (
        (jsonb_array_length(keys) = 0) = (jwks_uri IS NOT NULL)),
    CONSTRAINT assertion_issuer_address_length CHECK (
        jwks_uri IS NULL OR char_length(jwks_uri) BETWEEN 1 AND 2000),
    CONSTRAINT assertion_issuer_algorithms_known CHECK (
        cardinality(algorithms) BETWEEN 1 AND 3
        AND algorithms <@ ARRAY['ES256', 'RS256', 'PS256']::text[]),
    CONSTRAINT assertion_issuer_scopes_count CHECK (cardinality(scopes) BETWEEN 1 AND 50),
    CONSTRAINT assertion_issuer_lifetime CHECK (max_lifetime_seconds BETWEEN 60 AND 3600),
    CONSTRAINT assertion_issuer_rule_known CHECK (
        subject_rule IN ('user_id', 'linked_identity', 'workload_bindings')),
    -- The identity provider of `linked_identity`, and only then.
    CONSTRAINT assertion_issuer_rule_provider CHECK (
        (identity_provider_id IS NOT NULL) = (subject_rule = 'linked_identity'))
);

SELECT platform.enable_tenant_rls('oauth.assertion_issuer');

-- The list of a tenant's issuers, newest first.
CREATE INDEX assertion_issuer_created_idx
    ON oauth.assertion_issuer (tenant_id, created_at DESC);

-- The clients that may present an issuer's assertions: a row goes when
-- the issuer or the client goes.
CREATE TABLE oauth.assertion_issuer_client (
    tenant_id uuid NOT NULL,
    issuer_id uuid NOT NULL,
    client_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, issuer_id, client_id),
    CONSTRAINT assertion_issuer_client_issuer_fk
        FOREIGN KEY (tenant_id, issuer_id)
        REFERENCES oauth.assertion_issuer (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT assertion_issuer_client_client_fk
        FOREIGN KEY (tenant_id, client_id)
        REFERENCES oauth.client (tenant_id, id) ON DELETE CASCADE
);

SELECT platform.enable_tenant_rls('oauth.assertion_issuer_client');

-- The issuers that list a client, for the removal of the client.
CREATE INDEX assertion_issuer_client_client_idx
    ON oauth.assertion_issuer_client (tenant_id, client_id);

-- The subjects of an issuer of `workload_bindings`, each bound to a
-- service account or an agent.
CREATE TABLE oauth.assertion_issuer_binding (
    tenant_id   uuid NOT NULL,
    issuer_id   uuid NOT NULL,
    -- Compared byte for byte.
    subject     text COLLATE "C" NOT NULL,
    -- The workload. Not a reference: contexts do not reference each
    -- other's tables.
    workload_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, issuer_id, subject),
    CONSTRAINT assertion_issuer_binding_issuer_fk
        FOREIGN KEY (tenant_id, issuer_id)
        REFERENCES oauth.assertion_issuer (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT assertion_issuer_binding_subject_length CHECK (
        char_length(subject) BETWEEN 1 AND 255)
);

SELECT platform.enable_tenant_rls('oauth.assertion_issuer_binding');

-- The register of access tokens names the issuer whose assertion a token
-- was issued for. Removing the issuer removes the records of its tokens,
-- which are then not in force.
ALTER TABLE oauth.access_token
    ADD COLUMN assertion_issuer_id uuid,
    ADD CONSTRAINT access_token_assertion_issuer_fk
        FOREIGN KEY (tenant_id, assertion_issuer_id)
        REFERENCES oauth.assertion_issuer (tenant_id, id) ON DELETE CASCADE;

CREATE INDEX access_token_assertion_issuer_idx
    ON oauth.access_token (tenant_id, assertion_issuer_id)
    WHERE assertion_issuer_id IS NOT NULL;
