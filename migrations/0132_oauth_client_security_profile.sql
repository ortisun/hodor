-- Issue-145: the security profile a client is held to, whose rules are
-- checked by the domain when the client is saved and at every request.
-- Only the FAPI 2.0 Security Profile is built.
-- See docs/architecture/contexts/oauth.md, "Security profiles", and
-- docs/decisions/0092-the-fapi-2-0-security-profile-as-built-first.md.

ALTER TABLE oauth.client
    ADD COLUMN security_profile text,
    ADD CONSTRAINT client_security_profile_known CHECK (
        security_profile IS NULL OR security_profile IN ('fapi2_security'));
