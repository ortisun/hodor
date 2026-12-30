-- Migration 0200 could see no rows when the schema owner was subject to
-- forced row-level security. As in 0169, exempt only the owner during
-- the backfill. The migration runs in one transaction.
ALTER TABLE authentication.transaction NO FORCE ROW LEVEL SECURITY;
UPDATE authentication.transaction SET flow_name = 'built-in' WHERE flow_name = 'sign-in';
ALTER TABLE authentication.transaction FORCE ROW LEVEL SECURITY;
