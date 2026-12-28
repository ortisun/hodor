-- Reuse the same facts for subsequent steps and report-only evaluation.
ALTER TABLE authentication.transaction ADD COLUMN signals jsonb;
