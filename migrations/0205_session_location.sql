-- These snapshots contain only country and optional first-level region.
ALTER TABLE session.session ADD COLUMN location jsonb;
ALTER TABLE session.sign_in_history ADD COLUMN location jsonb;
