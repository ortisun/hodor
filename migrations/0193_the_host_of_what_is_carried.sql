-- Issue-186: what a client or a browser carries is good only at the
-- address it was made at. Each of these records the tenant's host it was
-- made on, or null for the installation's address, so that every row made
-- before reads as it was made. At the other address each is unknown, and
-- answered as an unknown one is. See docs/architecture/contexts/tenant.md,
-- "Two issuers", and docs/decisions/0131-a-tenants-own-host.md.

ALTER TABLE authentication.transaction ADD COLUMN host text;
ALTER TABLE session.session ADD COLUMN host text;
ALTER TABLE oauth.authorization_request ADD COLUMN host text;
ALTER TABLE oauth.authorization_code ADD COLUMN host text;
ALTER TABLE oauth.refresh_token_family ADD COLUMN host text;
ALTER TABLE oauth.device_authorization ADD COLUMN host text;
ALTER TABLE oauth.backchannel_authentication_request ADD COLUMN host text;
ALTER TABLE oauth.backchannel_notification ADD COLUMN host text;
ALTER TABLE oauth.logout_delivery ADD COLUMN host text;
ALTER TABLE federation.pending_authorization ADD COLUMN host text;
ALTER TABLE credential.webauthn_credential ADD COLUMN host text;
ALTER TABLE credential.webauthn_registration ADD COLUMN host text;
