-- Issue-184: a provider's lifecycle and what it says. What happens to the
-- people of a provider when it is disabled (`on_disable`), and the run of
-- that policy the worker applies 100 people at a time; which of the
-- provider and the person wins each field at a sign-in (`precedence`); and
-- the groups a claim's value gives (`group_mappings`). See
-- docs/architecture/contexts/federation.md, "Disabling a provider",
-- "Keeping a person up to date" and "Groups from a provider", and
-- docs/decisions/0130-providers-lifecycle-and-what-they-say.md.

ALTER TABLE federation.identity_provider
    ADD COLUMN on_disable text NOT NULL DEFAULT 'keep',
    ADD COLUMN precedence jsonb NOT NULL DEFAULT '{}',
    ADD COLUMN group_mappings jsonb NOT NULL DEFAULT '[]',
    ADD COLUMN policy_run text,
    ADD COLUMN policy_run_after uuid,
    ADD COLUMN policy_run_people integer,
    ADD COLUMN policy_run_started_at timestamptz,
    ADD CONSTRAINT identity_provider_on_disable_known
    CHECK (on_disable IN ('keep', 'end_sessions', 'unlink')),
    ADD CONSTRAINT identity_provider_precedence_shape
    CHECK (
        jsonb_typeof(precedence) = 'object'
        AND jsonb_array_length(jsonb_path_query_array(precedence, '$.keyvalue()')) <= 64
        AND NOT jsonb_path_exists(
            precedence,
            '$.* ? (@ != "provider" && @ != "person" && @ != "once")'
        )
    ),
    ADD CONSTRAINT identity_provider_group_mappings_shape
    CHECK (
        jsonb_typeof(group_mappings) = 'array'
        AND jsonb_array_length(group_mappings) <= 50
    ),
    -- Only a provider whose fields an organization controls vouches for a
    -- group; the federation context refuses the others, and the database
    -- holds it as well.
    ADD CONSTRAINT identity_provider_group_mappings_need_a_vouching_kind
    CHECK (
        kind NOT IN ('github', 'facebook', 'linkedin', 'apple')
        OR jsonb_array_length(group_mappings) = 0
    ),
    -- The policy, the count and the start all present or all absent; the
    -- last person done only with them.
    ADD CONSTRAINT identity_provider_policy_run_whole
    CHECK (
        (policy_run IS NULL AND policy_run_after IS NULL
            AND policy_run_people IS NULL AND policy_run_started_at IS NULL)
        OR (policy_run IN ('end_sessions', 'unlink')
            AND policy_run_people >= 0 AND policy_run_started_at IS NOT NULL)
    ),
    -- A policy runs only while its provider is disabled.
    ADD CONSTRAINT identity_provider_policy_run_while_disabled
    CHECK (policy_run IS NULL OR status = 'disabled');

-- What the worker's job `provider_policies` looks for, across tenants.
CREATE INDEX identity_provider_policy_run_idx
    ON federation.identity_provider (tenant_id, id)
    WHERE policy_run IS NOT NULL;
