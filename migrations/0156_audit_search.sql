-- Issue-166: the audit log searched. Every event made while the server
-- answers a request carries its address, which the outbox keeps until the
-- worker records it; every record keeps it, and PostgreSQL computes the
-- record's client and targets from what the hash already covers. See
-- docs/architecture/contexts/audit.md, "The client and the address" and
-- "Searching", and docs/decisions/0112-the-audit-log-searched-kept-and-exported.md.

ALTER TABLE platform.outbox ADD COLUMN address text;

-- The identifiers the details name: the value of every field at the top of
-- the details whose name ends in `_id` and whose value is text. The audit
-- context computes the same in `AuditRecord::targets`.
CREATE FUNCTION audit.targets_of(details jsonb) RETURNS text[]
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $$
    SELECT COALESCE(array_agg(field.value #>> '{}' ORDER BY field.key), '{}'::text[])
    FROM jsonb_each(CASE WHEN jsonb_typeof(details) = 'object' THEN details ELSE '{}'::jsonb END)
         AS field
    WHERE right(field.key, 3) = '_id' AND jsonb_typeof(field.value) = 'string'
$$;

-- Adding columns changes no record: the trigger that keeps records from
-- being changed is not fired by a new column, and the generated columns
-- are computed from what every record already holds.
ALTER TABLE audit.record
    -- The address of the request that caused the record; covered by the
    -- hash when present.
    ADD COLUMN address text,
    -- The event's own `client_id` when it carries one as text, otherwise
    -- the actor's identifier when the actor is a client. The audit context
    -- computes the same in `AuditRecord::client`.
    ADD COLUMN client_id text GENERATED ALWAYS AS (
        CASE
            WHEN jsonb_typeof(details -> 'client_id') = 'string' THEN details ->> 'client_id'
            WHEN actor ->> 'kind' = 'client' THEN actor ->> 'id'
        END
    ) STORED,
    ADD COLUMN targets text[] GENERATED ALWAYS AS (audit.targets_of(details)) STORED,
    ADD CONSTRAINT record_address_is_an_address
        CHECK (address IS NULL OR address::inet = address::inet);

CREATE INDEX record_by_actor ON audit.record (tenant_id, actor);
CREATE INDEX record_by_action ON audit.record (tenant_id, action);
CREATE INDEX record_by_client ON audit.record (tenant_id, client_id) WHERE client_id IS NOT NULL;
CREATE INDEX record_by_address ON audit.record (tenant_id, address) WHERE address IS NOT NULL;
CREATE INDEX record_by_occurrence ON audit.record (tenant_id, occurred_at);
CREATE INDEX record_by_recording ON audit.record (tenant_id, recorded_at);
CREATE INDEX record_by_target ON audit.record USING gin (targets);
