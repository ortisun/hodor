-- Issue-195: the requests of the device authorization grant (RFC 8628),
-- each waiting for a person to type its user code and answer, polled for
-- its tokens once, or expiring. Both codes are kept only as their SHA-256.
-- See docs/architecture/contexts/oauth.md, "The device authorization
-- grant", and docs/decisions/0128-the-device-authorization-grant.md.

CREATE TABLE oauth.device_authorization (
    tenant_id        uuid        NOT NULL,
    id               uuid        NOT NULL,
    -- The SHA-256 of the device code.
    device_code_hash bytea       NOT NULL,
    -- The SHA-256 of the user code's eight capitals.
    user_code_hash   bytea       NOT NULL,
    client_id        uuid        NOT NULL,
    scopes           text[]      NOT NULL,
    audiences        text[]      NOT NULL,
    status           text        NOT NULL,
    interval_seconds integer     NOT NULL,
    last_polled_at   timestamptz,
    received_at      timestamptz NOT NULL,
    expires_at       timestamptz NOT NULL,
    -- The person who answered. Not a reference: contexts do not reference
    -- each other's tables.
    user_id          uuid,
    answered_at      timestamptz,
    -- The sign-in that approved the request.
    session_id       uuid,
    signed_in_at     timestamptz,
    methods          text[],
    acr              text,
    -- The grant made when the tokens were given.
    grant_id         uuid,
    redeemed_at      timestamptz,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT device_authorization_client
        FOREIGN KEY (tenant_id, client_id)
        REFERENCES oauth.client (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT device_authorization_device_code_unique UNIQUE (tenant_id, device_code_hash),
    CONSTRAINT device_authorization_user_code_unique UNIQUE (tenant_id, user_code_hash),
    CONSTRAINT device_authorization_hash_shape CHECK (
        octet_length(device_code_hash) = 32 AND octet_length(user_code_hash) = 32),
    CONSTRAINT device_authorization_status_known CHECK (
        status IN ('pending', 'approved', 'denied', 'redeemed')),
    CONSTRAINT device_authorization_interval_shape CHECK (
        interval_seconds BETWEEN 5 AND 60),
    CONSTRAINT device_authorization_life CHECK (
        expires_at > received_at AND expires_at <= received_at + interval '600 seconds'),
    -- Answered, by a person, only once it is no longer pending.
    CONSTRAINT device_authorization_answered CHECK (
        (user_id IS NULL AND answered_at IS NULL) = (status = 'pending')
        AND (user_id IS NULL) = (answered_at IS NULL)),
    -- The approving sign-in, for an approved or redeemed request only.
    CONSTRAINT device_authorization_sign_in CHECK (
        (session_id IS NOT NULL AND signed_in_at IS NOT NULL AND methods IS NOT NULL)
            = (status IN ('approved', 'redeemed'))
        AND (acr IS NULL OR status IN ('approved', 'redeemed'))),
    -- The grant, for a redeemed request only.
    CONSTRAINT device_authorization_redeemed CHECK (
        (grant_id IS NOT NULL AND redeemed_at IS NOT NULL) = (status = 'redeemed'))
);

SELECT platform.enable_tenant_rls('oauth.device_authorization');

-- The requests a person answered, for the erasure of a person.
CREATE INDEX device_authorization_user
    ON oauth.device_authorization (tenant_id, user_id)
    WHERE user_id IS NOT NULL;

-- What the worker removes, oldest first.
CREATE INDEX device_authorization_expires_at
    ON oauth.device_authorization (expires_at);
