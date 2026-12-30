-- Encryption is an explicit property of one registration, independent of
-- the keys authorized to sign login or logout requests.
ALTER TABLE oauth.saml_client
    ADD COLUMN encryption_certificate text
    CHECK (octet_length(encryption_certificate) BETWEEN 1 AND 16384);
