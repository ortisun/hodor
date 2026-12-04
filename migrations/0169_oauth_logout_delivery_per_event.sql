-- Issue-176: a client is sent one logout token per event, no longer one
-- per session: the end of a session and an application signed out of it
-- are two events, each told. See docs/architecture/contexts/oauth.md,
-- "Signing an application out of a session", and Decision 0119.

-- The event that made the delivery: `session.revoked` or
-- `oauth.application_signed_out`. A delivery made before took its own
-- identifier, which no event has.
-- Row-level security is forced on the table, so it is lifted for the
-- filling alone, in this transaction, and forced again.
ALTER TABLE oauth.logout_delivery ADD COLUMN event_id uuid;
ALTER TABLE oauth.logout_delivery NO FORCE ROW LEVEL SECURITY;
UPDATE oauth.logout_delivery SET event_id = id;
ALTER TABLE oauth.logout_delivery FORCE ROW LEVEL SECURITY;
ALTER TABLE oauth.logout_delivery ALTER COLUMN event_id SET NOT NULL;

ALTER TABLE oauth.logout_delivery
    DROP CONSTRAINT logout_delivery_once_per_client_and_session,
    ADD CONSTRAINT logout_delivery_once_per_event_and_client
        UNIQUE (tenant_id, event_id, client_id);
