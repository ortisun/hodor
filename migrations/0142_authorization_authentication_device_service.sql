-- A fourth built-in role of Hodor's administration,
-- `authentication_device_service`, which holds only
-- `backchannel-authentication:answer`: the role of the service that
-- reports a person's answer to a backchannel authentication request.
-- See docs/architecture/contexts/authorization.md, "Roles", and Decision
-- 0100.

ALTER TABLE "authorization".role_assignment
    DROP CONSTRAINT role_assignment_built_in,
    -- The built-in roles: only these four, only to users, for the whole
    -- tenant, without a start or an end.
    ADD CONSTRAINT role_assignment_built_in CHECK (
        namespace <> 'hodor:admin'
        OR (role IN ('tenant_administrator', 'tenant_auditor', 'certificate_signer',
                     'authentication_device_service')
            AND principal_kind = 'user'
            AND application = ''
            AND valid_from IS NULL
            AND valid_until IS NULL));
