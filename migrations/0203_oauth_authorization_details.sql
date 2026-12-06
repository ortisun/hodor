-- Issue-197: the authorization details a person agreed to, kept with what
-- they were agreed for, as Hodor wrote them after checking them (RFC 9396).
-- A pending or pushed request keeps its details in its `request`, with
-- every other parameter. See docs/architecture/contexts/oauth.md, "Rich
-- authorization requests", and
-- docs/decisions/0136-rich-authorization-requests.md.

-- What the grant gives, in full: what its tokens carry, those of their
-- audiences' types.
ALTER TABLE oauth.authorization_grant
    ADD COLUMN authorization_details jsonb,
    ADD CONSTRAINT authorization_grant_details_array CHECK (
        authorization_details IS NULL OR jsonb_typeof(authorization_details) = 'array');

-- What the person answered, in full, with the answer.
ALTER TABLE oauth.consent_history
    ADD COLUMN authorization_details jsonb,
    ADD CONSTRAINT consent_history_details_array CHECK (
        authorization_details IS NULL OR jsonb_typeof(authorization_details) = 'array');

-- What a device request asks, shown on the device page.
ALTER TABLE oauth.device_authorization
    ADD COLUMN authorization_details jsonb,
    ADD CONSTRAINT device_authorization_details_array CHECK (
        authorization_details IS NULL OR jsonb_typeof(authorization_details) = 'array');

-- What a backchannel request asks, shown to the person.
ALTER TABLE oauth.backchannel_authentication_request
    ADD COLUMN authorization_details jsonb,
    ADD CONSTRAINT backchannel_authentication_request_details_array CHECK (
        authorization_details IS NULL OR jsonb_typeof(authorization_details) = 'array');

-- What the refresh that last moved the family asked for, for a retry,
-- which must ask for the same; null when it asked for none.
ALTER TABLE oauth.refresh_token_family
    ADD COLUMN moved_authorization_details jsonb,
    ADD CONSTRAINT refresh_token_family_moved_details_array CHECK (
        moved_authorization_details IS NULL
        OR jsonb_typeof(moved_authorization_details) = 'array');
