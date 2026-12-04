-- The federation context: which claim or attribute of an identity provider
-- gives which of the tenant's custom attributes to a person it creates.
-- See docs/architecture/contexts/federation.md, "Custom attributes from a
-- provider", and docs/decisions/0113-custom-attributes.md.

ALTER TABLE federation.identity_provider
    ADD COLUMN custom_attributes jsonb NOT NULL DEFAULT '{}',
    ADD CONSTRAINT identity_provider_custom_attributes CHECK (
        jsonb_typeof(custom_attributes) = 'object'
    );
