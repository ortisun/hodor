-- Issue-196: the assertions of the JWT bearer grant presented to a tenant,
-- by their issuer's `iss` and their `jti`, remembered until they can no
-- longer be accepted, so that each is used once. It references nothing,
-- so that an issuer removed and named again finds what was remembered.
-- See docs/architecture/contexts/oauth.md, "Checking an assertion".

CREATE TABLE oauth.jwt_bearer_assertion (
    tenant_id  uuid        NOT NULL,
    -- Both compared byte for byte.
    issuer     text        COLLATE "C" NOT NULL,
    jti        text        COLLATE "C" NOT NULL,
    -- The assertion's `exp` and the 60 seconds allowed for clocks.
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, issuer, jti),
    CONSTRAINT jwt_bearer_assertion_issuer_length CHECK (char_length(issuer) BETWEEN 1 AND 2000),
    CONSTRAINT jwt_bearer_assertion_jti_length CHECK (char_length(jti) BETWEEN 1 AND 255)
);

SELECT platform.enable_tenant_rls('oauth.jwt_bearer_assertion');

-- What the cleanup removes, oldest first.
CREATE INDEX jwt_bearer_assertion_expires_at
    ON oauth.jwt_bearer_assertion (expires_at);
