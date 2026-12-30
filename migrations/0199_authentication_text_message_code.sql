-- Issue-190: codes by text message, to sign in, as a second factor and to
-- verify a phone number; the channel of a message of the queue; the counts
-- of asking for a text; and the limited endpoint `text_message`.
-- See docs/architecture/contexts/authentication.md, "Codes by text
-- message", docs/architecture/contexts/notification.md, "Text messages",
-- and docs/decisions/0134-hotp-text-messages-and-phone-numbers.md.

CREATE TABLE authentication.text_message_code (
    tenant_id      uuid        NOT NULL,
    id             uuid        NOT NULL,
    purpose        text        NOT NULL,
    -- The sign-in that asked, for `sign_in` and `second_factor`;
    -- deliberately not a foreign key, so that the cleanup of each table
    -- goes its own way.
    transaction_id uuid,
    -- SHA-256 of the number asked about, normalized as the identifier
    -- step normalizes it: what attempts are counted by.
    number_key     bytea       NOT NULL,
    -- The number being verified, for `phone_verification` only.
    phone_number   text,
    -- A user of the identity context, or null when the number belongs to
    -- nobody who may sign in; deliberately not a foreign key.
    user_id        uuid,
    -- SHA-256 of the code. The code is not stored.
    code_hash      bytea       NOT NULL,
    -- Wrong codes of a verification; five end it.
    rejections     smallint    NOT NULL DEFAULT 0,
    created_at     timestamptz NOT NULL,
    expires_at     timestamptz NOT NULL,
    used_at        timestamptz,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT text_message_code_purpose_known
        CHECK (purpose IN ('sign_in', 'second_factor', 'phone_verification')),
    -- A code of a sign-in belongs to it; a verification belongs to a
    -- person and names the number.
    CONSTRAINT text_message_code_owner CHECK (
        CASE purpose
            WHEN 'phone_verification' THEN transaction_id IS NULL
                AND user_id IS NOT NULL AND phone_number IS NOT NULL
            ELSE transaction_id IS NOT NULL AND phone_number IS NULL
        END),
    CONSTRAINT text_message_code_number_is_sha256 CHECK (octet_length(number_key) = 32),
    CONSTRAINT text_message_code_is_sha256 CHECK (octet_length(code_hash) = 32),
    CONSTRAINT text_message_code_phone_written
        CHECK (phone_number IS NULL OR phone_number ~ '^\+[1-9][0-9]{6,14}$'),
    CONSTRAINT text_message_code_rejections_bounded CHECK (rejections BETWEEN 0 AND 5),
    CONSTRAINT text_message_code_lifetime CHECK (expires_at > created_at),
    -- Only something sent to a person can be used.
    CONSTRAINT text_message_code_used_by_someone CHECK (used_at IS NULL OR user_id IS NOT NULL)
);

SELECT platform.enable_tenant_rls('authentication.text_message_code');

-- Asking again replaces the row: one code per sign-in, and one
-- verification waiting per person.
CREATE UNIQUE INDEX text_message_code_transaction_idx
    ON authentication.text_message_code (tenant_id, transaction_id)
    WHERE transaction_id IS NOT NULL;
CREATE UNIQUE INDEX text_message_code_verification_idx
    ON authentication.text_message_code (tenant_id, user_id)
    WHERE purpose = 'phone_verification';

-- Finding the tenants with expired rows, for the cleanup.
CREATE INDEX text_message_code_expires_idx ON authentication.text_message_code (expires_at);

-- Asking for a text is counted apart from signing in: asking never locks
-- anyone out.
ALTER TABLE authentication.attempt_counter
    DROP CONSTRAINT attempt_counter_kind_known,
    ADD CONSTRAINT attempt_counter_kind_known CHECK (subject_kind IN (
        'identifier', 'address', 'text_message_number', 'text_message_address'));

-- A message of the queue is an email or a text message.
ALTER TABLE notification.message
    ADD COLUMN channel text NOT NULL DEFAULT 'email',
    ADD CONSTRAINT message_channel_known CHECK (channel IN ('email', 'text_message'));

-- The limited endpoint `text_message`, counted by the authentication
-- context for every asking.
ALTER TABLE tenant.request_counter
    DROP CONSTRAINT request_counter_endpoint_known,
    ADD CONSTRAINT request_counter_endpoint_known CHECK (endpoint IN (
        'token', 'pushed_request', 'backchannel_authentication', 'revocation',
        'introspection', 'authorization', 'registration', 'authorization_api',
        'interaction', 'identity_provider', 'device_authorization',
        'device_verification', 'text_message'));
