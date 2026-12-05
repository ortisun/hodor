-- Issue-182: the routing rules of a tenant, which choose the identity
-- providers a sign-in is offered and whether Hodor's own ways are allowed.
-- At most 50 a tenant, which the use cases count. A rule names its
-- application and its providers by identifier without foreign keys: the
-- application belongs to the OAuth context, and providers are never
-- deleted. See docs/architecture/contexts/federation.md, "Routing and home
-- realm discovery", and docs/decisions/0125-routing-and-home-realm-discovery.md.

CREATE TABLE federation.routing_rule (
    tenant_id      uuid        NOT NULL,
    id             uuid        NOT NULL,
    name           text        NOT NULL,
    priority       integer     NOT NULL,
    application_id uuid,
    domains        text[]      NOT NULL,
    networks       text[]      NOT NULL,
    provider_ids   uuid[]      NOT NULL,
    own_ways       boolean     NOT NULL,
    created_at     timestamptz NOT NULL,
    updated_at     timestamptz NOT NULL,
    version        integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT routing_rule_name_length CHECK (char_length(name) BETWEEN 1 AND 64),
    CONSTRAINT routing_rule_priority_range CHECK (priority BETWEEN 1 AND 1000),
    CONSTRAINT routing_rule_domains_counted CHECK (cardinality(domains) <= 20),
    CONSTRAINT routing_rule_networks_counted CHECK (cardinality(networks) <= 20),
    CONSTRAINT routing_rule_providers_counted CHECK (cardinality(provider_ids) <= 10),
    -- A rule offers a provider or Hodor's own ways: never nothing.
    CONSTRAINT routing_rule_offers_something
        CHECK (own_ways OR cardinality(provider_ids) > 0),
    CONSTRAINT routing_rule_version_counted CHECK (version >= 0)
);

SELECT platform.enable_tenant_rls('federation.routing_rule');
