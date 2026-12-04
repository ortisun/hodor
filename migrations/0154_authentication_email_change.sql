-- The authentication context: verification tokens of the purpose
-- `email_change`, which the link sent to a person's new email address
-- carries. Such a token names its user, as one of password recovery does.
-- See docs/architecture/contexts/authentication.md, "Changing an email
-- address".

ALTER TABLE authentication.verification_token
    DROP CONSTRAINT verification_token_purpose_known,
    DROP CONSTRAINT verification_token_recovery_has_a_user;

ALTER TABLE authentication.verification_token
    ADD CONSTRAINT verification_token_purpose_known
        CHECK (purpose IN ('registration', 'password_recovery', 'email_change')),
    ADD CONSTRAINT verification_token_recovery_has_a_user
        CHECK ((purpose IN ('password_recovery', 'email_change')) = (user_id IS NOT NULL));

-- Replacing the earlier link of a person when they ask again, whatever
-- address it was sent to.
CREATE INDEX verification_token_unused_of_user_idx
    ON authentication.verification_token (tenant_id, purpose, user_id)
    WHERE used_at IS NULL AND replaced_at IS NULL AND user_id IS NOT NULL;
