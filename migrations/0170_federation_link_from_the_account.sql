-- Issue-176: a person links an identity from the account page and unlinks
-- one. A link gets an identifier the page names it by, and a pending
-- authorization may be for a link, keyed by the session, with the person
-- it is for. See docs/architecture/contexts/federation.md, "Linking from
-- the account page", and Decision 0119.

-- Each link made before gets an identifier of its own as the column is
-- added; a link made after is given one by the server.
ALTER TABLE federation.external_identity
    ADD COLUMN id uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE federation.external_identity
    ALTER COLUMN id DROP DEFAULT,
    ADD CONSTRAINT external_identity_id_unique UNIQUE (tenant_id, id);

-- Absent for a sign-in, whose key is its transaction; present for a link,
-- whose key is the session it was begun in.
ALTER TABLE federation.pending_authorization ADD COLUMN link_user_id uuid;
