-- The authentication context: a sign-in whose password step proved a
-- temporary password waits for a new one once every step is satisfied.
-- See docs/architecture/contexts/authentication.md, "Choosing a new
-- password at a sign-in".

ALTER TABLE authentication.transaction
    ADD COLUMN new_password_required boolean NOT NULL DEFAULT false;
