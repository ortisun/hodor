-- Issue-180: two kinds of identity provider, Sign in with Apple and
-- Microsoft accounts of several organizations, each with settings of its
-- own. See docs/architecture/contexts/federation.md, "Signing in with
-- Apple" and "Microsoft accounts of any organization", and Decision 0124.

ALTER TABLE federation.identity_provider
    DROP CONSTRAINT identity_provider_kind_known;
ALTER TABLE federation.identity_provider
    ADD CONSTRAINT identity_provider_kind_known
    CHECK (kind IN ('openid_connect', 'github', 'ldap', 'saml', 'apple', 'microsoft'));

-- Apple's team and key at Apple, and the key as the key provider answered
-- it: the identifier it was handed over under, the provider's name, the
-- material only that provider can use and the public key, a JSON Web Key.
-- The key itself is never here. All present for `apple`, all absent for
-- any other kind.
ALTER TABLE federation.identity_provider
    ADD COLUMN apple_team_id      text,
    ADD COLUMN apple_key_id       text,
    ADD COLUMN apple_key_version  uuid,
    ADD COLUMN apple_key_provider text,
    ADD COLUMN apple_key_material bytea,
    ADD COLUMN apple_key_public   jsonb,
    ADD CONSTRAINT identity_provider_apple_settings
    CHECK (
        CASE WHEN kind = 'apple' THEN
            apple_team_id ~ '^[A-Z0-9]{10}$' AND apple_key_id ~ '^[A-Z0-9]{10}$'
            AND apple_key_version IS NOT NULL
            AND apple_key_provider IS NOT NULL AND char_length(apple_key_provider) BETWEEN 1 AND 64
            AND apple_key_material IS NOT NULL AND octet_length(apple_key_material) BETWEEN 1 AND 4096
            AND apple_key_public IS NOT NULL AND jsonb_typeof(apple_key_public) = 'object'
        ELSE
            apple_team_id IS NULL AND apple_key_id IS NULL AND apple_key_version IS NULL
            AND apple_key_provider IS NULL AND apple_key_material IS NULL
            AND apple_key_public IS NULL
        END
    );

-- The Microsoft tenants a provider lets in, or any. Both present for
-- `microsoft`, both absent for any other kind: 1 to 100 tenants and
-- `false`, or none and `true`.
ALTER TABLE federation.identity_provider
    ADD COLUMN microsoft_allowed_tenants text[],
    ADD COLUMN microsoft_any_tenant      boolean,
    ADD CONSTRAINT identity_provider_microsoft_settings
    CHECK (
        CASE WHEN kind = 'microsoft' THEN
            microsoft_allowed_tenants IS NOT NULL AND microsoft_any_tenant IS NOT NULL
            AND cardinality(microsoft_allowed_tenants) <= 100
            AND microsoft_any_tenant = (cardinality(microsoft_allowed_tenants) = 0)
        ELSE
            microsoft_allowed_tenants IS NULL AND microsoft_any_tenant IS NULL
        END
    );
