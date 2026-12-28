-- Recognition is scoped to the person and tenant. No session, address or
-- user agent is a substitute for possession of the device cookie.
CREATE TABLE session.known_device (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    secret_hash bytea NOT NULL CHECK (octet_length(secret_hash) = 32),
    host text,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    description text,
    trusted_until timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, user_id, secret_hash)
);
SELECT platform.enable_tenant_rls('session.known_device');
CREATE INDEX known_device_expiry ON session.known_device (last_seen);
CREATE INDEX known_device_history ON session.known_device (tenant_id,user_id,last_seen DESC);
ALTER TABLE session.session ADD COLUMN device_id uuid;
