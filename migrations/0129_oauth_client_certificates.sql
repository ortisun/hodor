-- Issue-146: clients that are not workloads prove who they are with a
-- certificate over mutual TLS. `tls_client_auth` may be bound, in place of
-- a workload's identity, to one subject value of RFC 8705, section 2.1.2,
-- checked against the tenant's own authorities for client certificates;
-- `self_signed_tls_client_auth` is bound to the client's keys.
-- See docs/architecture/contexts/oauth.md, "The certificate of a client of
-- mutual TLS", and docs/decisions/0087-certificates-of-clients-that-are-not-workloads.md.

ALTER TABLE oauth.client
    DROP CONSTRAINT client_method_known,
    ADD CONSTRAINT client_method_known CHECK (authentication_method IN
        ('client_secret_basic', 'client_secret_post', 'private_key_jwt', 'spiffe_jwt',
         'tls_client_auth', 'self_signed_tls_client_auth', 'spiffe_x509', 'linkerd_identity',
         'none')),
    -- The member of RFC 8705 and its value, compared as the domain says:
    -- byte for byte here.
    ADD COLUMN certificate_subject_kind text COLLATE "C",
    ADD COLUMN certificate_subject text COLLATE "C",
    ADD CONSTRAINT client_certificate_subject_whole CHECK (
        (certificate_subject_kind IS NULL) = (certificate_subject IS NULL)),
    ADD CONSTRAINT client_certificate_subject_kind_known CHECK (
        certificate_subject_kind IN ('subject_dn', 'san_dns', 'san_uri', 'san_ip', 'san_email')),
    ADD CONSTRAINT client_certificate_subject_length CHECK (
        char_length(certificate_subject) BETWEEN 1 AND 2000),
    DROP CONSTRAINT client_identity_of_its_method,
    -- `tls_client_auth` holds exactly one of a SPIFFE identifier, a Linkerd
    -- identity and a subject value; any other method none of the three but
    -- the identities it took before.
    ADD CONSTRAINT client_identity_of_its_method CHECK (
        CASE authentication_method
            WHEN 'spiffe_jwt' THEN spiffe_id IS NOT NULL AND linkerd_identity IS NULL
                AND certificate_subject IS NULL
            WHEN 'spiffe_x509' THEN spiffe_id IS NOT NULL AND linkerd_identity IS NULL
                AND certificate_subject IS NULL
            WHEN 'linkerd_identity' THEN linkerd_identity IS NOT NULL AND spiffe_id IS NULL
                AND certificate_subject IS NULL
            WHEN 'tls_client_auth' THEN
                (spiffe_id IS NOT NULL)::int + (linkerd_identity IS NOT NULL)::int
                    + (certificate_subject IS NOT NULL)::int = 1
            ELSE spiffe_id IS NULL AND linkerd_identity IS NULL AND certificate_subject IS NULL
        END),
    -- A client that proves who it is with a certificate of its own keys may
    -- publish them at an address, as one of `private_key_jwt` does.
    DROP CONSTRAINT client_jwks_uri_needs_private_key_jwt,
    ADD CONSTRAINT client_jwks_uri_needs_private_key_jwt CHECK (
        jwks_uri IS NULL
        OR authentication_method IN ('private_key_jwt', 'self_signed_tls_client_auth'));

-- The authorities a tenant trusts to issue the certificates of its clients
-- of `tls_client_auth` with a subject value. Nothing here is secret.
CREATE TABLE oauth.client_certificate_authority (
    tenant_id   uuid        NOT NULL,
    id          uuid        NOT NULL,
    name        text        NOT NULL,
    certificate bytea       NOT NULL,
    fingerprint text        COLLATE "C" NOT NULL,
    subject     text        NOT NULL,
    issuer      text        NOT NULL,
    not_before  timestamptz NOT NULL,
    not_after   timestamptz NOT NULL,
    added_at    timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT client_certificate_authority_once UNIQUE (tenant_id, fingerprint),
    CONSTRAINT client_certificate_authority_name_length CHECK (char_length(name) BETWEEN 1 AND 200),
    CONSTRAINT client_certificate_authority_size CHECK (
        octet_length(certificate) BETWEEN 1 AND 16384),
    CONSTRAINT client_certificate_authority_fingerprint_form CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    CONSTRAINT client_certificate_authority_validity CHECK (not_before < not_after)
);

SELECT platform.enable_tenant_rls('oauth.client_certificate_authority');
