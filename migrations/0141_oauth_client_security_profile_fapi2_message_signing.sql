-- Issue-150: a client may be held to FAPI 2.0 Message Signing,
-- `fapi2_message_signing`, beside the FAPI 2.0 Security Profile and FAPI
-- 1.0 Advanced. Only the check constraint of migrations 0132 and 0140
-- changes; the rules of each profile are the domain's.
-- See docs/architecture/contexts/oauth.md, "FAPI 2.0 Message Signing", and
-- docs/decisions/0098-the-fapi-2-0-message-signing-profile.md.

ALTER TABLE oauth.client
    DROP CONSTRAINT client_security_profile_known,
    ADD CONSTRAINT client_security_profile_known CHECK (
        security_profile IS NULL
        OR security_profile IN ('fapi2_security', 'fapi2_message_signing', 'fapi1_advanced'));
