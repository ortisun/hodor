-- Issue-149: how a client's signed introspection answers are signed, its
-- `introspection_signed_response_alg` of RFC 9701: ES256, RS256, PS256 or
-- EdDSA, the four a client's ID tokens may be signed with. ES256, Hodor's
-- own default, for every client made before it.
-- See docs/architecture/contexts/oauth.md, "Signed introspection answers",
-- and docs/decisions/0094-signed-introspection-answers.md.

ALTER TABLE oauth.client
    ADD COLUMN introspection_signed_response_alg text NOT NULL DEFAULT 'ES256'
        CONSTRAINT client_introspection_signed_response_alg_known
            CHECK (introspection_signed_response_alg IN ('ES256', 'RS256', 'PS256', 'EdDSA'));
