ALTER TABLE oauth.saml_client ADD COLUMN single_logout_service text
    CHECK (single_logout_service IS NULL OR
        (single_logout_service LIKE 'https://%' AND cardinality(signing_certificates) > 0));

-- One current, opaque index per registration and browser session. The
-- subject and its format remain sealed. Session IDs belong to another context.
CREATE TABLE oauth.saml_participant (
    tenant_id uuid NOT NULL,
    client_id uuid NOT NULL,
    session_id uuid NOT NULL,
    binding bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, session_id, client_id),
    FOREIGN KEY (tenant_id, client_id) REFERENCES oauth.saml_client(tenant_id, id) ON DELETE CASCADE
);
SELECT platform.enable_tenant_rls('oauth.saml_participant');
CREATE INDEX saml_participant_expiry_idx ON oauth.saml_participant (tenant_id, expires_at);
