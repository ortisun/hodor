-- Issue-144, first part: DPoP (RFC 9449). The proofs that passed, by their
-- key and `jti`, so that each is used once; a client that requires a proof
-- with every token request; and the key a public client's refresh token
-- family, or an authorization code, is bound to.
-- See docs/architecture/contexts/oauth.md, "DPoP", and
-- docs/decisions/0086-dpop-as-built-first.md.

CREATE TABLE oauth.dpop_proof (
    tenant_id     uuid        NOT NULL,
    -- The SHA-256 of the proof's key, as RFC 7638 makes it.
    key_thumbprint bytea      NOT NULL,
    -- The `jti` of the proof, compared byte for byte.
    jti           text        COLLATE "C" NOT NULL,
    -- 60 seconds after the proof's `iat`: the last moment it is accepted.
    expires_at    timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, key_thumbprint, jti),
    CONSTRAINT dpop_proof_key_thumbprint_shape CHECK (octet_length(key_thumbprint) = 32),
    CONSTRAINT dpop_proof_jti_shape CHECK (char_length(jti) BETWEEN 1 AND 64)
);

SELECT platform.enable_tenant_rls('oauth.dpop_proof');

-- What the worker removes, oldest first.
CREATE INDEX dpop_proof_expires_at ON oauth.dpop_proof (expires_at);

ALTER TABLE oauth.client
    ADD COLUMN dpop_bound_access_tokens boolean NOT NULL DEFAULT false,
    -- The authorization endpoint sees no proof, so a client that requires
    -- one is never marked for access tokens through the browser.
    ADD CONSTRAINT client_dpop_bound_no_browser_access_tokens CHECK (
        browser_access_tokens IS NULL OR NOT dpop_bound_access_tokens);

ALTER TABLE oauth.refresh_token_family
    -- The thumbprint of the key a public client's family is bound to, or
    -- null for a family bound to none.
    ADD COLUMN dpop_key_thumbprint bytea,
    ADD CONSTRAINT refresh_token_family_dpop_key_thumbprint_shape CHECK (
        dpop_key_thumbprint IS NULL OR octet_length(dpop_key_thumbprint) = 32);

ALTER TABLE oauth.authorization_code
    -- The thumbprint of the key a proof must be of for the code to be
    -- redeemed, or null for a code bound to none.
    ADD COLUMN dpop_key_thumbprint bytea,
    ADD CONSTRAINT authorization_code_dpop_key_thumbprint_shape CHECK (
        dpop_key_thumbprint IS NULL OR octet_length(dpop_key_thumbprint) = 32);
