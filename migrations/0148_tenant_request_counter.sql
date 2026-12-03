-- Issue-159: the counters of limits on requests, one row per tenant,
-- limited endpoint, bound, key and window of one minute. Every server
-- counts in the same rows, so an installation counts once.
-- See docs/architecture/contexts/tenant.md, "Limits on requests", and
-- docs/decisions/0105-limits-on-requests.md.

CREATE TABLE tenant.request_counter (
    tenant_id    uuid        NOT NULL,
    endpoint     text        NOT NULL,
    bound        text        NOT NULL,
    -- SHA-256 of the client's identifier or of the address; empty for the
    -- bound per tenant. Neither is stored in clear.
    key          bytea       NOT NULL,
    window_start timestamptz NOT NULL,
    window_end   timestamptz NOT NULL,
    count        integer     NOT NULL,
    PRIMARY KEY (tenant_id, endpoint, bound, key, window_start),
    CONSTRAINT request_counter_endpoint_known CHECK (endpoint IN (
        'token', 'pushed_request', 'backchannel_authentication', 'revocation',
        'introspection', 'authorization', 'registration', 'authorization_api',
        'interaction', 'identity_provider')),
    CONSTRAINT request_counter_bound_known CHECK (bound IN ('tenant', 'client', 'address')),
    CONSTRAINT request_counter_key_fits_its_bound CHECK (
        (bound = 'tenant' AND octet_length(key) = 0)
        OR (bound <> 'tenant' AND octet_length(key) = 32)),
    CONSTRAINT request_counter_window_is_a_minute CHECK (
        window_end = window_start + interval '1 minute'),
    CONSTRAINT request_counter_counts_something CHECK (count >= 1)
);

SELECT platform.enable_tenant_rls('tenant.request_counter');

-- Finding the tenants with ended windows, for the cleanup.
CREATE INDEX request_counter_window_end_idx ON tenant.request_counter (window_end);
