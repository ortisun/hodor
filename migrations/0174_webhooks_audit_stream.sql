-- Issue-172: the audit streams of a tenant, each sending its audit log in
-- the order of its chain to a security event management system, and the
-- sealed secrets of the streams of JSON lines. A stream's place is the
-- sequence of the last record it delivered; a failing stream holds it.
-- See docs/architecture/contexts/webhooks.md, "Audit streams", and
-- docs/decisions/0121-alerts-and-audit-streams.md.

CREATE TABLE webhooks.audit_stream (
    tenant_id             uuid        NOT NULL,
    id                    uuid        NOT NULL,
    format                text        NOT NULL,
    address               text        NOT NULL,
    description           text,
    certificate_authority text,
    status                text        NOT NULL,
    place                 bigint      NOT NULL,
    attempts              integer     NOT NULL,
    next_attempt_at       timestamptz NOT NULL,
    leased_until          timestamptz,
    last_error            text,
    failing_since         timestamptz,
    last_delivered_at     timestamptz,
    created_at            timestamptz NOT NULL,
    updated_at            timestamptz NOT NULL,
    version               integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT audit_stream_format_known CHECK (format IN ('syslog', 'json_lines')),
    CONSTRAINT audit_stream_address_length CHECK (char_length(address) BETWEEN 1 AND 1000),
    CONSTRAINT audit_stream_description_length CHECK (char_length(description) <= 200),
    CONSTRAINT audit_stream_certificate_authority_of_syslog CHECK (
        certificate_authority IS NULL
        OR (format = 'syslog' AND char_length(certificate_authority) <= 16384)
    ),
    CONSTRAINT audit_stream_status_known CHECK (status IN ('delivering', 'failing')),
    CONSTRAINT audit_stream_place_not_negative CHECK (place >= 0),
    CONSTRAINT audit_stream_attempts_not_negative CHECK (attempts >= 0),
    CONSTRAINT audit_stream_last_error_length CHECK (char_length(last_error) <= 500),
    CONSTRAINT audit_stream_failing_since_when_failing
        CHECK ((status = 'failing') = (failing_since IS NOT NULL))
);

SELECT platform.enable_tenant_rls('webhooks.audit_stream');

-- The worker's search for streams that are due, across tenants, which
-- also reads each tenant's chain head through its platform connection.
CREATE INDEX audit_stream_due_idx ON webhooks.audit_stream (next_attempt_at);

-- `sealed_secret` is sealed with the secret box for the purpose
-- `webhooks.signing_secret`, as an endpoint's; `expires_at` is NULL for the
-- current secret.
CREATE TABLE webhooks.audit_stream_secret (
    tenant_id       uuid        NOT NULL,
    id              uuid        NOT NULL,
    audit_stream_id uuid        NOT NULL,
    sealed_secret   bytea       NOT NULL,
    created_at      timestamptz NOT NULL,
    expires_at      timestamptz,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT audit_stream_secret_stream_fk
        FOREIGN KEY (tenant_id, audit_stream_id)
        REFERENCES webhooks.audit_stream (tenant_id, id) ON DELETE CASCADE
);

SELECT platform.enable_tenant_rls('webhooks.audit_stream_secret');
CREATE INDEX audit_stream_secret_stream_idx
    ON webhooks.audit_stream_secret (tenant_id, audit_stream_id);
