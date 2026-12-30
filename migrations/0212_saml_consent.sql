-- Consume a browser decision once, retaining the request ID for replay protection.
-- The digest binds the challenge to its tenant session and request.
ALTER TABLE oauth.saml_request ADD COLUMN consent_hash bytea
    CHECK (octet_length(consent_hash) = 32);
