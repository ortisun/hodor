-- Issue-177: a person asks for their account's deletion, carried out after
-- the tenant's grace period unless they sign in. The moment it is due is
-- kept on the person. See docs/architecture/contexts/identity.md,
-- "Deletion asked by the person", and Decision 0122.

ALTER TABLE identity."user"
    ADD COLUMN deletion_due_at timestamptz,
    -- Only a person asks, and a Deleted person has nothing left to delete.
    ADD CONSTRAINT user_deletion_due_only_for_a_person CHECK (
        deletion_due_at IS NULL OR (kind = 'human' AND status <> 'deleted')
    );

-- The worker finds the deletions that are due across tenants.
CREATE INDEX user_deletion_due ON identity."user" (deletion_due_at)
    WHERE deletion_due_at IS NOT NULL;
