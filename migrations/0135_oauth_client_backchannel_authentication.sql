-- Issue-154: the settings of a client of client-initiated backchannel
-- authentication, its delivery mode and the algorithm its requests are
-- signed with. Only the poll mode is built.
-- See docs/architecture/contexts/oauth.md, "Which clients", and
-- docs/decisions/0095-backchannel-authentication-as-built-first.md.

ALTER TABLE oauth.client
    ADD COLUMN backchannel_token_delivery_mode text,
    ADD COLUMN backchannel_authentication_request_signing_alg text,
    ADD CONSTRAINT client_backchannel_delivery_mode_known CHECK (
        backchannel_token_delivery_mode IS NULL
        OR backchannel_token_delivery_mode IN ('poll')),
    -- A client with the grant has a mode, and only such a client.
    ADD CONSTRAINT client_backchannel_needs_grant CHECK (
        (backchannel_token_delivery_mode IS NOT NULL)
        = ('urn:openid:params:grant-type:ciba' = ANY (grant_types))),
    ADD CONSTRAINT client_backchannel_signing_alg_known CHECK (
        backchannel_authentication_request_signing_alg IS NULL
        OR backchannel_authentication_request_signing_alg IN ('ES256', 'RS256', 'PS256')),
    ADD CONSTRAINT client_backchannel_signing_alg_needs_grant CHECK (
        backchannel_authentication_request_signing_alg IS NULL
        OR 'urn:openid:params:grant-type:ciba' = ANY (grant_types));
