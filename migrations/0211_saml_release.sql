-- Existing clients keep their opaque subjects and release no attributes.
ALTER TABLE oauth.saml_client
    ADD COLUMN email_name_id boolean NOT NULL DEFAULT false,
    ADD COLUMN attributes jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(attributes) = 'object');
