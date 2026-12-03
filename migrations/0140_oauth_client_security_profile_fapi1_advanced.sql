-- Issue-151: a client may be held to FAPI 1.0 Advanced, `fapi1_advanced`,
-- beside the FAPI 2.0 Security Profile. Only the check constraint of
-- migration 0132 changes; the rules of each profile are the domain's.
-- See docs/architecture/contexts/oauth.md, "FAPI 1.0 Advanced", and
-- docs/decisions/0099-fapi-1-0-advanced-as-a-profile-of-a-client.md.

ALTER TABLE oauth.client
    DROP CONSTRAINT client_security_profile_known,
    ADD CONSTRAINT client_security_profile_known CHECK (
        security_profile IS NULL
        OR security_profile IN ('fapi2_security', 'fapi1_advanced'));
