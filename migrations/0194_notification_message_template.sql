-- Issue-188: a tenant's versions of Hodor's message templates, one per
-- template and language, and the previews the console shows for five
-- minutes. See docs/architecture/contexts/notification.md, "A tenant's
-- messages", and docs/decisions/0132-a-tenants-messages.md.

CREATE TABLE notification.message_template (
    tenant_id  uuid        NOT NULL,
    template   text        NOT NULL,
    language   text        NOT NULL,
    subject    text        NOT NULL,
    body       text        NOT NULL,
    changed_by jsonb       NOT NULL,
    changed_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, template, language),
    CONSTRAINT message_template_language_written
        CHECK (language ~ '^[a-z]{2,3}(-[A-Z]{2})?$'),
    CONSTRAINT message_template_subject_bounded
        CHECK (char_length(subject) BETWEEN 1 AND 200),
    CONSTRAINT message_template_body_bounded
        CHECK (char_length(body) BETWEEN 1 AND 10000)
);

SELECT platform.enable_tenant_rls('notification.message_template');

-- The HTML of a preview is read only by the actor who asked, until it
-- expires; the cleanup kind `message_previews` removes it then.
CREATE TABLE notification.message_preview (
    tenant_id  uuid        NOT NULL,
    id         uuid        NOT NULL,
    asked_by   jsonb       NOT NULL,
    html       text        NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

SELECT platform.enable_tenant_rls('notification.message_preview');
