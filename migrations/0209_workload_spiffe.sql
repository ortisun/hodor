-- Stop all outstanding workload credentials at cutover. An old access
-- token does not record how the workload authenticated. This includes
-- exchanged tokens, but excludes JWT bearer tokens issued for people.
-- As in 0208, the owner is exempt only inside this transaction.
ALTER TABLE oauth.access_token NO FORCE ROW LEVEL SECURITY;
ALTER TABLE identity."user" NO FORCE ROW LEVEL SECURITY;
UPDATE oauth.access_token AS token
SET revoked_at = CURRENT_TIMESTAMP, revocation_reason = 'workload_spiffe_required'
WHERE principal_id IS NOT NULL AND revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP
  AND NOT EXISTS (
      SELECT 1 FROM identity."user" AS person
      WHERE person.tenant_id = token.tenant_id AND person.id = token.principal_id
        AND person.kind = 'human'
  );
ALTER TABLE identity."user" FORCE ROW LEVEL SECURITY;
ALTER TABLE oauth.access_token FORCE ROW LEVEL SECURITY;

ALTER TABLE credential.api_key NO FORCE ROW LEVEL SECURITY;
UPDATE credential.api_key
SET revoked_at = CURRENT_TIMESTAMP, revocation_reason = 'workload_spiffe_required'
WHERE revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP;
ALTER TABLE credential.api_key FORCE ROW LEVEL SECURITY;
