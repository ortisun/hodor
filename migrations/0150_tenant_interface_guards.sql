-- Issue-163: the guards of the administration interface. The idempotency
-- keys of its POST requests, kept a day per tenant and caller with their
-- answer sealed, and the locks of the resources it is changing, shared by
-- every server of an installation.
-- See docs/architecture/contexts/tenant.md, "Guards of the administration
-- interface", and docs/decisions/0109-the-conventions-of-the-administration-interface.md.

CREATE TABLE tenant.idempotency_key (
    tenant_id     uuid        NOT NULL,
    id            uuid        NOT NULL,
    caller_id     uuid        NOT NULL,
    key           text        NOT NULL,
    -- SHA-256 of the method, the path and the body of the first request.
    fingerprint   bytea       NOT NULL,
    -- The answer's status, once answered.
    status        integer,
    -- The answer's location and body, sealed for the purpose
    -- `tenant.idempotency_answer`; empty when the installation cannot seal.
    sealed_answer bytea,
    claimed_until timestamptz NOT NULL,
    answered_at   timestamptz,
    expires_at    timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT idempotency_key_one_per_caller UNIQUE (tenant_id, caller_id, key),
    CONSTRAINT idempotency_key_is_visible_ascii CHECK (
        key ~ '^[!-~]{1,255}$'),
    CONSTRAINT idempotency_key_fingerprint_is_a_digest CHECK (
        octet_length(fingerprint) = 32),
    CONSTRAINT idempotency_key_answer_is_a_success CHECK (
        status IS NULL OR status BETWEEN 200 AND 299),
    CONSTRAINT idempotency_key_answered_together CHECK (
        (status IS NULL) = (answered_at IS NULL)
        AND (status IS NOT NULL OR sealed_answer IS NULL))
);

SELECT platform.enable_tenant_rls('tenant.idempotency_key');

-- Finding the tenants with keys past their day, for the cleanup.
CREATE INDEX idempotency_key_expires_at_idx ON tenant.idempotency_key (expires_at);

CREATE TABLE tenant.resource_lock (
    tenant_id  uuid        NOT NULL,
    -- The path of the resource's read, such as `/clients/0193f1c2-…`.
    resource   text        NOT NULL,
    holder     uuid        NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, resource),
    CONSTRAINT resource_lock_names_a_path CHECK (
        resource LIKE '/%' AND char_length(resource) <= 1000)
);

SELECT platform.enable_tenant_rls('tenant.resource_lock');

CREATE INDEX resource_lock_expires_at_idx ON tenant.resource_lock (expires_at);
