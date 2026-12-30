-- Issue-181: two kinds of identity provider, Facebook and LinkedIn, with
-- no settings of their own. See docs/architecture/contexts/federation.md,
-- "Signing in with Facebook" and "Signing in with LinkedIn", and
-- Decision 0126.

ALTER TABLE federation.identity_provider
    DROP CONSTRAINT identity_provider_kind_known;
ALTER TABLE federation.identity_provider
    ADD CONSTRAINT identity_provider_kind_known
    CHECK (kind IN ('openid_connect', 'github', 'ldap', 'saml', 'apple', 'microsoft',
                    'facebook', 'linkedin'));

-- Facebook vouches for no address, so a Facebook provider creates nobody
-- and trusts no address; anybody registers any address at LinkedIn, so a
-- LinkedIn provider trusts none either. The federation context refuses
-- both; the database holds them as well.
ALTER TABLE federation.identity_provider
    ADD CONSTRAINT identity_provider_vouches_only_by_its_word
    CHECK (
        (kind <> 'facebook' OR (NOT creates_users AND NOT trusts_email))
        AND (kind <> 'linkedin' OR NOT trusts_email)
    );
