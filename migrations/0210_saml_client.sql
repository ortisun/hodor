-- A SAML client belongs to one application. Entity IDs are exact and
-- tenant-local. They cannot be shared by two applications of a tenant.
CREATE TABLE oauth.saml_client (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    application_id uuid NOT NULL,
    entity_id text COLLATE "C" NOT NULL CHECK (octet_length(entity_id) BETWEEN 1 AND 1024),
    assertion_consumer_service text NOT NULL CHECK (assertion_consumer_service LIKE 'https://%'),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, application_id)
        REFERENCES oauth.application (tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, entity_id)
);

SELECT platform.enable_tenant_rls('oauth.saml_client');
CREATE INDEX saml_client_application_idx ON oauth.saml_client (tenant_id, application_id, entity_id);

-- Replays are refused across all replicas, for longer than the request
-- freshness window. No assertions, subject identifiers or relay state.
CREATE TABLE oauth.saml_request (
    tenant_id uuid NOT NULL,
    client_id uuid NOT NULL,
    request_id text COLLATE "C" NOT NULL CHECK (octet_length(request_id) BETWEEN 1 AND 256),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, client_id, request_id),
    FOREIGN KEY (tenant_id, client_id) REFERENCES oauth.saml_client (tenant_id, id) ON DELETE CASCADE
);
SELECT platform.enable_tenant_rls('oauth.saml_request');
CREATE INDEX saml_request_expiry_idx ON oauth.saml_request (tenant_id, expires_at);
