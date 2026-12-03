-- Issue-148: how the authorization endpoint's signed answers to a client
-- are signed, in the modes of JWT Secured Authorization Response Mode
-- (JARM): its `authorization_signed_response_alg`, ES256, RS256, PS256 or
-- EdDSA, and ES256 for every client made before it, as an administrator's
-- client gets unless it chooses.
-- See docs/architecture/contexts/oauth.md, "Signed answers", and
-- docs/decisions/0093-signed-authorization-responses.md.

ALTER TABLE oauth.client
    ADD COLUMN authorization_signed_response_alg text NOT NULL DEFAULT 'ES256'
        CONSTRAINT client_authorization_signed_response_alg_known
            CHECK (authorization_signed_response_alg IN ('ES256', 'RS256', 'PS256', 'EdDSA'));
