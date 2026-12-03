-- Issue-152: a client's encrypted answers and encrypted request objects.
-- A client may ask for its ID tokens, its UserInfo answers, the
-- authorization endpoint's signed answers (JARM) and its signed
-- introspection answers (RFC 9701) to be encrypted to a key of its own, and may name how it encrypts its request
-- objects to the tenant: each a key management algorithm, its `_alg` of
-- OpenID Connect Registration, and a content encryption, its `_enc`. Any
-- confidential client may then have a key set address, for its keys of
-- `use` `enc`. That a key fits is checked by the domain.
-- See docs/architecture/contexts/oauth.md, "Encrypted answers" and
-- "Encrypted request objects", and Decision 0096.

ALTER TABLE oauth.client
    ADD COLUMN id_token_encrypted_response_alg text,
    ADD COLUMN id_token_encrypted_response_enc text,
    ADD COLUMN userinfo_encrypted_response_alg text,
    ADD COLUMN userinfo_encrypted_response_enc text,
    ADD COLUMN request_object_encryption_alg text,
    ADD COLUMN request_object_encryption_enc text,
    ADD COLUMN authorization_encrypted_response_alg text,
    ADD COLUMN authorization_encrypted_response_enc text,
    ADD COLUMN introspection_encrypted_response_alg text,
    ADD COLUMN introspection_encrypted_response_enc text;

ALTER TABLE oauth.client
    -- Only the names Hodor offers: never `RSA1_5` or `dir`, and a request
    -- object only to the algorithms of the tenant's keys.
    ADD CONSTRAINT client_encryption_algorithms_known CHECK (
        (id_token_encrypted_response_alg IS NULL OR id_token_encrypted_response_alg IN
            ('RSA-OAEP', 'RSA-OAEP-256', 'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW'))
        AND (userinfo_encrypted_response_alg IS NULL OR userinfo_encrypted_response_alg IN
            ('RSA-OAEP', 'RSA-OAEP-256', 'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW'))
        AND (authorization_encrypted_response_alg IS NULL
            OR authorization_encrypted_response_alg IN
            ('RSA-OAEP', 'RSA-OAEP-256', 'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW'))
        AND (introspection_encrypted_response_alg IS NULL
            OR introspection_encrypted_response_alg IN
            ('RSA-OAEP', 'RSA-OAEP-256', 'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW'))
        AND (request_object_encryption_alg IS NULL OR request_object_encryption_alg IN
            ('RSA-OAEP-256', 'ECDH-ES'))
        AND (id_token_encrypted_response_enc IS NULL OR id_token_encrypted_response_enc IN
            ('A128CBC-HS256', 'A256CBC-HS512', 'A128GCM', 'A256GCM'))
        AND (userinfo_encrypted_response_enc IS NULL OR userinfo_encrypted_response_enc IN
            ('A128CBC-HS256', 'A256CBC-HS512', 'A128GCM', 'A256GCM'))
        AND (authorization_encrypted_response_enc IS NULL
            OR authorization_encrypted_response_enc IN
            ('A128CBC-HS256', 'A256CBC-HS512', 'A128GCM', 'A256GCM'))
        AND (introspection_encrypted_response_enc IS NULL
            OR introspection_encrypted_response_enc IN
            ('A128CBC-HS256', 'A256CBC-HS512', 'A128GCM', 'A256GCM'))
        AND (request_object_encryption_enc IS NULL OR request_object_encryption_enc IN
            ('A128CBC-HS256', 'A256CBC-HS512', 'A128GCM', 'A256GCM'))),
    -- Each `_enc` with its `_alg`, and each `_alg` with its `_enc`: the
    -- default content encryption is written, not left to be guessed.
    ADD CONSTRAINT client_encryption_enc_needs_alg CHECK (
        (id_token_encrypted_response_alg IS NULL) = (id_token_encrypted_response_enc IS NULL)
        AND (userinfo_encrypted_response_alg IS NULL) = (userinfo_encrypted_response_enc IS NULL)
        AND (authorization_encrypted_response_alg IS NULL)
            = (authorization_encrypted_response_enc IS NULL)
        AND (introspection_encrypted_response_alg IS NULL)
            = (introspection_encrypted_response_enc IS NULL)
        AND (request_object_encryption_alg IS NULL) = (request_object_encryption_enc IS NULL)),
    -- A public client encrypts nothing.
    ADD CONSTRAINT client_encryption_confidential CHECK (
        client_type = 'confidential'
        OR (id_token_encrypted_response_alg IS NULL
            AND userinfo_encrypted_response_alg IS NULL
            AND authorization_encrypted_response_alg IS NULL
            AND introspection_encrypted_response_alg IS NULL
            AND request_object_encryption_alg IS NULL));

-- Any confidential client may have a key set address, for its keys of
-- `use` `enc`; a public client has none.
ALTER TABLE oauth.client
    DROP CONSTRAINT client_jwks_uri_needs_private_key_jwt,
    ADD CONSTRAINT client_jwks_uri_confidential CHECK (
        jwks_uri IS NULL OR client_type = 'confidential');
