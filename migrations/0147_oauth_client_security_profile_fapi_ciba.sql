-- Issue-157: a client may be held to FAPI-CIBA, `fapi_ciba`, beside the
-- FAPI 2.0 Security Profile, FAPI 2.0 Message Signing (migration 0141) and
-- FAPI 1.0 Advanced. Only the check constraint of migrations 0132, 0140
-- and 0141 changes; the rules of each profile are the domain's.
-- See docs/architecture/contexts/oauth.md, "FAPI-CIBA", and
-- docs/decisions/0104-fapi-ciba-as-a-profile-of-a-client.md.

ALTER TABLE oauth.client
    DROP CONSTRAINT client_security_profile_known,
    ADD CONSTRAINT client_security_profile_known CHECK (
        security_profile IS NULL
        OR security_profile IN (
            'fapi2_security', 'fapi2_message_signing', 'fapi1_advanced', 'fapi_ciba'));
