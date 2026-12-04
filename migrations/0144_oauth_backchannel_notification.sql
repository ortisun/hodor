-- Issue-156: the ping and push modes of client-initiated backchannel
-- authentication. A client of either names where it is notified; a request
-- of either keeps its mode, and its `client_notification_token` and
-- `auth_req_id` sealed until its notification ends; and one notification
-- carries the answer of a request to its client.
-- See docs/architecture/contexts/oauth.md, "Ping and push", and
-- docs/decisions/0101-ping-and-push-notifications-from-the-worker.md.

ALTER TABLE oauth.client
    DROP CONSTRAINT client_backchannel_delivery_mode_known,
    ADD CONSTRAINT client_backchannel_delivery_mode_known CHECK (
        backchannel_token_delivery_mode IS NULL
        OR backchannel_token_delivery_mode IN ('poll', 'ping', 'push')),
    -- Compared byte for byte; checked for a public address when it is set,
    -- and again by the guarded client at every attempt.
    ADD COLUMN backchannel_client_notification_endpoint text COLLATE "C",
    ADD CONSTRAINT client_backchannel_notification_endpoint_form CHECK (
        char_length(backchannel_client_notification_endpoint) BETWEEN 1 AND 2000
        AND (backchannel_client_notification_endpoint LIKE 'https://%'
            OR backchannel_client_notification_endpoint LIKE 'http://%')),
    -- A client of the ping or push mode has an endpoint, and only such a
    -- client.
    ADD CONSTRAINT client_backchannel_notification_endpoint_needs_mode CHECK (
        (backchannel_client_notification_endpoint IS NOT NULL)
        = (backchannel_token_delivery_mode IS NOT NULL
            AND backchannel_token_delivery_mode IN ('ping', 'push')));

-- A request made before this migration was made in the poll mode.
ALTER TABLE oauth.backchannel_authentication_request
    ADD COLUMN delivery_mode text NOT NULL DEFAULT 'poll',
    -- Sealed for the tenant, with the purposes
    -- `oauth.backchannel_notification_token` and
    -- `oauth.backchannel_auth_req_id`; erased when the notification ends.
    ADD COLUMN sealed_notification_token bytea,
    ADD COLUMN sealed_auth_req_id bytea,
    ADD CONSTRAINT backchannel_authentication_request_mode_known CHECK (
        delivery_mode IN ('poll', 'ping', 'push')),
    ADD CONSTRAINT backchannel_authentication_request_sealed_together CHECK (
        (sealed_notification_token IS NULL) = (sealed_auth_req_id IS NULL)),
    ADD CONSTRAINT backchannel_authentication_request_sealed_only_when_notified CHECK (
        sealed_notification_token IS NULL OR delivery_mode IN ('ping', 'push'));

ALTER TABLE oauth.backchannel_authentication_request
    ALTER COLUMN delivery_mode DROP DEFAULT;

CREATE TABLE oauth.backchannel_notification (
    tenant_id            uuid        NOT NULL,
    id                   uuid        NOT NULL,
    request_id           uuid        NOT NULL,
    client_id            uuid        NOT NULL,
    mode                 text        NOT NULL,
    status               text        NOT NULL,
    attempts             integer     NOT NULL,
    next_attempt_at      timestamptz NOT NULL,
    leased_until         timestamptz,
    last_response_status integer,
    last_error           text,
    created_at           timestamptz NOT NULL,
    finished_at          timestamptz,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT backchannel_notification_request_fk
        FOREIGN KEY (tenant_id, request_id)
        REFERENCES oauth.backchannel_authentication_request (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT backchannel_notification_client_fk
        FOREIGN KEY (tenant_id, client_id)
        REFERENCES oauth.client (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT backchannel_notification_once_per_request UNIQUE (tenant_id, request_id),
    CONSTRAINT backchannel_notification_mode_known CHECK (mode IN ('ping', 'push')),
    CONSTRAINT backchannel_notification_status_known CHECK (
        status IN ('pending', 'delivered', 'set_aside')),
    CONSTRAINT backchannel_notification_attempts_not_negative CHECK (attempts >= 0),
    CONSTRAINT backchannel_notification_last_error_length CHECK (char_length(last_error) <= 500),
    CONSTRAINT backchannel_notification_finished_when_not_pending
        CHECK ((status = 'pending') = (finished_at IS NULL)),
    CONSTRAINT backchannel_notification_leased_only_while_pending
        CHECK (status = 'pending' OR leased_until IS NULL)
);

SELECT platform.enable_tenant_rls('oauth.backchannel_notification');

-- The worker's search for notifications that are due, across tenants.
CREATE INDEX backchannel_notification_due_idx
    ON oauth.backchannel_notification (next_attempt_at)
    WHERE status = 'pending';
-- The notifications a client has in flight.
CREATE INDEX backchannel_notification_leased_idx
    ON oauth.backchannel_notification (tenant_id, client_id, leased_until)
    WHERE status = 'pending' AND leased_until IS NOT NULL;
-- The notifications of a client, for the reference that removes them with
-- it.
CREATE INDEX backchannel_notification_client_idx
    ON oauth.backchannel_notification (tenant_id, client_id);
