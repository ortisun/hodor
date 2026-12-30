-- Issue-195: the two limited endpoints of the device authorization grant,
-- `device_authorization`, the endpoint a device asks for its codes at, and
-- `device_verification`, the routes of the device page where a person
-- types a user code.
-- See docs/architecture/contexts/tenant.md, "Limits on requests", and
-- docs/decisions/0128-the-device-authorization-grant.md.

ALTER TABLE tenant.request_counter
    DROP CONSTRAINT request_counter_endpoint_known,
    ADD CONSTRAINT request_counter_endpoint_known CHECK (endpoint IN (
        'token', 'pushed_request', 'backchannel_authentication', 'revocation',
        'introspection', 'authorization', 'registration', 'authorization_api',
        'interaction', 'identity_provider', 'device_authorization',
        'device_verification'));
