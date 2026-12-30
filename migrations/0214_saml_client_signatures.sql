-- An empty set preserves existing unsigned registrations. A nonempty
-- set requires authentication on every service-provider request.
ALTER TABLE oauth.saml_client
    ADD COLUMN signing_certificates text[] NOT NULL DEFAULT '{}'
    CHECK (cardinality(signing_certificates) <= 4);
