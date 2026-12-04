-- Issue-172: a tenant's choices of alerts: the security contacts every
-- alert is emailed to, and the alerts it turned off. One row per tenant
-- that changed them; a tenant without one has no contacts and every alert
-- on. See docs/architecture/contexts/webhooks.md, "Alerts", and
-- docs/decisions/0121-alerts-and-audit-streams.md.

CREATE TABLE webhooks.alert_settings (
    tenant_id         uuid        NOT NULL PRIMARY KEY,
    security_contacts text[]      NOT NULL,
    turned_off        text[]      NOT NULL,
    updated_at        timestamptz NOT NULL,
    version           integer     NOT NULL DEFAULT 0,
    CONSTRAINT alert_settings_contacts_bounded CHECK (
        cardinality(security_contacts) <= 10
        AND array_position(security_contacts, NULL) IS NULL
    ),
    CONSTRAINT alert_settings_turned_off_known CHECK (
        turned_off <@ ARRAY['administrator_role_given', 'key_revoked', 'policy_published',
                            'break_glass_account_used', 'posture_worsened']::text[]
    ),
    CONSTRAINT alert_settings_version_not_negative CHECK (version >= 0)
);

SELECT platform.enable_tenant_rls('webhooks.alert_settings');
