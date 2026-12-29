ALTER TABLE federation.identity_provider ADD COLUMN saml_single_logout_address text
    CHECK (saml_single_logout_address IS NULL OR (kind='saml' AND saml_single_logout_address LIKE 'https://%'));

-- A checked identity is first bound to the authentication transaction.
-- It belongs to a session only after all remaining factors have succeeded.
CREATE TABLE federation.saml_session (
    tenant_id uuid NOT NULL,
    transaction_id uuid NOT NULL,
    provider_id uuid NOT NULL,
    user_id uuid NOT NULL,
    session_id uuid,
    binding bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, transaction_id),
    UNIQUE (tenant_id, session_id),
    FOREIGN KEY (tenant_id, provider_id) REFERENCES federation.identity_provider (tenant_id, id) ON DELETE CASCADE
);
SELECT platform.enable_tenant_rls('federation.saml_session');
CREATE INDEX saml_session_expiry_idx ON federation.saml_session (tenant_id, expires_at);
