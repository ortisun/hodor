-- Issue-190: HOTP tokens, whose codes are counter-based one-time
-- passwords (RFC 4226), and phone numbers as a third kind of login
-- identifier, which exists only verified.
-- See docs/architecture/contexts/credential.md, "HOTP tokens",
-- docs/architecture/contexts/identity.md, "Phone numbers", and
-- docs/decisions/0134-hotp-text-messages-and-phone-numbers.md.

CREATE TABLE credential.hotp (
    tenant_id     uuid        NOT NULL,
    id            uuid        NOT NULL,
    -- A user of the identity context; deliberately not a foreign key.
    user_id       uuid        NOT NULL,
    status        text        NOT NULL,
    -- The secret, sealed for the tenant and the purpose
    -- `credential.hotp_secret`. The secret itself is stored nowhere.
    sealed_secret bytea       NOT NULL,
    digits        smallint    NOT NULL,
    -- The next counter expected. Only ever raised, by a statement that
    -- changes the row only if it is not already past the code accepted.
    next_counter  bigint      NOT NULL,
    origin        text        NOT NULL,
    created_at    timestamptz NOT NULL,
    confirmed_at  timestamptz,
    last_used_at  timestamptz,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT hotp_status_known CHECK (status IN ('pending', 'active')),
    CONSTRAINT hotp_origin_known CHECK (origin IN ('enrolled', 'imported')),
    CONSTRAINT hotp_digits_known CHECK (digits IN (6, 8)),
    CONSTRAINT hotp_counter_not_negative CHECK (next_counter >= 0),
    -- Confirmed exactly when in use.
    CONSTRAINT hotp_confirmed_when_active
        CHECK ((status = 'active') = (confirmed_at IS NOT NULL)),
    -- At most one token in use and one enrollment waiting per user.
    CONSTRAINT hotp_one_per_status UNIQUE (tenant_id, user_id, status)
);

SELECT platform.enable_tenant_rls('credential.hotp');

-- A phone number is a login identifier only once the person typed back a
-- code texted to it: the database refuses a phone identifier without a
-- verification time.
ALTER TABLE identity.user_identifier
    DROP CONSTRAINT user_identifier_kind_known,
    ADD CONSTRAINT user_identifier_kind_known
        CHECK (kind IN ('username', 'email', 'phone')),
    ADD CONSTRAINT user_identifier_phone_verified
        CHECK (kind <> 'phone' OR verified_at IS NOT NULL),
    ADD CONSTRAINT user_identifier_phone_written
        CHECK (kind <> 'phone' OR value_normalized ~ '^\+[1-9][0-9]{6,14}$');

-- At most one phone number per person.
CREATE UNIQUE INDEX user_identifier_one_phone_idx
    ON identity.user_identifier (tenant_id, user_id)
    WHERE kind = 'phone';
