-- The primary pin remains mandatory for SAML. These are independent
-- signing keys during rollover, never a chain of certificate authorities.
ALTER TABLE federation.identity_provider
    ADD COLUMN saml_additional_certificates text[] NOT NULL DEFAULT '{}'
    CHECK (cardinality(saml_additional_certificates) <= 3 AND
        (kind = 'saml' OR cardinality(saml_additional_certificates) = 0));
