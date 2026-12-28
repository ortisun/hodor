-- Keep sign-in history independently of the lifetime of a browser session.
-- A refused attempt never has a session or a token.
CREATE TABLE session.sign_in_history (
    tenant_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    user_id uuid NOT NULL,
    recorded_at timestamptz NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('signed_in', 'stepped_up', 'refused_by_limit')),
    session_id uuid,
    assurance text NOT NULL,
    methods text[] NOT NULL,
    client_address text,
    client_description text,
    host text,
    PRIMARY KEY (tenant_id, id),
    CHECK ((session_id IS NULL) = (outcome = 'refused_by_limit'))
);

SELECT platform.enable_tenant_rls('session.sign_in_history');
CREATE INDEX sign_in_history_person
    ON session.sign_in_history (tenant_id, user_id, recorded_at DESC, id DESC);
CREATE INDEX sign_in_history_expiry ON session.sign_in_history (recorded_at);
