-- Issue-183: the domains whose accounts a provider links by itself, under
-- its explicit policy: none unless an administrator names them, at most 20,
-- written as the names of verified domains are. None for a Facebook or a
-- LinkedIn provider, where anybody registers with any address: the
-- federation context refuses them, and the database holds that as well,
-- as it does for their `trusts_email` (migration 0183). See
-- docs/architecture/contexts/federation.md, "Automatic linking", and
-- docs/decisions/0127-linking-with-proof-of-control.md.

ALTER TABLE federation.identity_provider
    ADD COLUMN automatic_linking_domains text[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT identity_provider_automatic_linking_domains_counted
    CHECK (cardinality(automatic_linking_domains) <= 20),
    ADD CONSTRAINT identity_provider_automatic_linking_needs_a_vouching_kind
    CHECK (
        kind NOT IN ('facebook', 'linkedin')
        OR cardinality(automatic_linking_domains) = 0
    );
