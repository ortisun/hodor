-- Resealing walks a tenant's rows in UUID order. Several SAML applications
-- can participate in one session, so neither part of its key alone suffices.
ALTER TABLE oauth.saml_participant
    ADD COLUMN id uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD UNIQUE (tenant_id, id);
