-- Issue-155: where the answer to a backchannel authentication request came
-- from, the account page or the tenant's authentication device service.
-- See docs/architecture/contexts/oauth.md, "Approving and denying", and
-- docs/decisions/0100-approving-a-backchannel-authentication-request.md.

ALTER TABLE oauth.backchannel_authentication_request
    ADD COLUMN answered_through text;

-- Requests answered before the column existed were answered by the tests
-- of Issue-154, through the use case the account page now calls.
UPDATE oauth.backchannel_authentication_request
    SET answered_through = 'account_page'
    WHERE status <> 'pending';

ALTER TABLE oauth.backchannel_authentication_request
    ADD CONSTRAINT backchannel_authentication_request_answered_through CHECK (
        (answered_through IS NULL) = (status = 'pending')
        AND (answered_through IS NULL
             OR answered_through IN ('account_page', 'device_service')));
