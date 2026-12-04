-- Issue-169: the admin console's own record of an administrator's use of
-- it, held beside the person's session. One per session at most, removed
-- with it. The idle limit is not stored: it is the tenant's, read at each
-- request. See docs/architecture/admin-console.md, "Administrator
-- sessions", docs/architecture/contexts/session.md and
-- docs/decisions/0115-administrators-sessions.md.

CREATE TABLE session.administrator_session (
    tenant_id           uuid        NOT NULL,
    session_id          uuid        NOT NULL,
    id                  uuid        NOT NULL,
    user_id             uuid        NOT NULL,
    started_at          timestamptz NOT NULL,
    last_activity_at    timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    assurance           text        NOT NULL,
    PRIMARY KEY (tenant_id, session_id),
    FOREIGN KEY (tenant_id, session_id)
        REFERENCES session.session (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT administrator_session_assurance_known
        CHECK (assurance IN ('single_factor', 'multi_factor', 'phishing_resistant')),
    CONSTRAINT administrator_session_times_ordered
        CHECK (started_at <= last_activity_at AND started_at < absolute_expires_at)
);

SELECT platform.enable_tenant_rls('session.administrator_session');
