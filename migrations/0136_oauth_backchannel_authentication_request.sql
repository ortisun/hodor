-- Issue-154: the requests of client-initiated backchannel authentication,
-- each waiting for the person it names until it is answered, polled for
-- its tokens once, or expires. `auth_req_id` is kept only as its SHA-256.
-- See docs/architecture/contexts/oauth.md, "Client-initiated backchannel
-- authentication", and
-- docs/decisions/0095-backchannel-authentication-as-built-first.md.

CREATE TABLE oauth.backchannel_authentication_request (
    tenant_id        uuid        NOT NULL,
    id               uuid        NOT NULL,
    -- The SHA-256 of `auth_req_id`.
    request_hash     bytea       NOT NULL,
    client_id        uuid        NOT NULL,
    -- The person the hint named. Not a reference: contexts do not
    -- reference each other's tables.
    user_id          uuid        NOT NULL,
    scopes           text[]      NOT NULL,
    audiences        text[]      NOT NULL,
    acr_values       text,
    binding_message  text,
    status           text        NOT NULL,
    interval_seconds integer     NOT NULL,
    last_polled_at   timestamptz,
    received_at      timestamptz NOT NULL,
    expires_at       timestamptz NOT NULL,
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
    CONSTRAINT backchannel_authentication_request_client
        FOREIGN KEY (tenant_id, client_id)
        REFERENCES oauth.client (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT backchannel_authentication_request_hash_unique UNIQUE (tenant_id, request_hash),
    CONSTRAINT backchannel_authentication_request_hash_shape CHECK (
        octet_length(request_hash) = 32),
    CONSTRAINT backchannel_authentication_request_status_known CHECK (
        status IN ('pending', 'approved', 'denied', 'redeemed')),
    CONSTRAINT backchannel_authentication_request_interval_shape CHECK (
        interval_seconds BETWEEN 5 AND 60),
    CONSTRAINT backchannel_authentication_request_life CHECK (
        expires_at > received_at AND expires_at <= received_at + interval '600 seconds'),
    CONSTRAINT backchannel_authentication_request_binding_message_shape CHECK (
        binding_message IS NULL OR char_length(binding_message) BETWEEN 1 AND 64),
    CONSTRAINT backchannel_authentication_request_acr_values_shape CHECK (
        acr_values IS NULL OR char_length(acr_values) BETWEEN 1 AND 255),
    -- Answered only once it is no longer pending.
    CONSTRAINT backchannel_authentication_request_answered CHECK (
        (answered_at IS NULL) = (status = 'pending')),
    -- The approving sign-in, for an approved or redeemed request only.
    CONSTRAINT backchannel_authentication_request_sign_in CHECK (
        (session_id IS NOT NULL AND signed_in_at IS NOT NULL AND methods IS NOT NULL)
            = (status IN ('approved', 'redeemed'))
        AND (acr IS NULL OR status IN ('approved', 'redeemed'))),
    -- The grant, for a redeemed request only.
    CONSTRAINT backchannel_authentication_request_redeemed CHECK (
        (grant_id IS NOT NULL AND redeemed_at IS NOT NULL) = (status = 'redeemed'))
);

SELECT platform.enable_tenant_rls('oauth.backchannel_authentication_request');

-- The requests waiting for a person, for the account page.
CREATE INDEX backchannel_authentication_request_waiting
    ON oauth.backchannel_authentication_request (tenant_id, user_id, expires_at)
    WHERE status = 'pending';

-- What the worker removes, oldest first.
CREATE INDEX backchannel_authentication_request_expires_at
    ON oauth.backchannel_authentication_request (expires_at);
