-- Issue-180: the pending authorization keeps the answer of any provider
-- that posts it by a form, a SAML identity provider's or Apple's, and
-- whether the provider vouched for the address. Its columns are named for
-- the answer, not for SAML. See docs/architecture/contexts/federation.md,
-- "When Apple's answer arrives", and Decision 0124.

ALTER TABLE federation.pending_authorization
    RENAME COLUMN saml_subject TO answer_subject;
ALTER TABLE federation.pending_authorization
    RENAME COLUMN saml_email TO answer_email;
ALTER TABLE federation.pending_authorization
    RENAME COLUMN saml_name TO answer_name;
ALTER TABLE federation.pending_authorization
    RENAME COLUMN saml_claims TO answer_claims;
ALTER TABLE federation.pending_authorization
    RENAME COLUMN saml_refusal TO answer_refusal;
ALTER TABLE federation.pending_authorization
    RENAME COLUMN saml_receipt_hash TO receipt_hash;

ALTER TABLE federation.pending_authorization
    RENAME CONSTRAINT pending_authorization_saml_answer_size TO pending_authorization_answer_size;
ALTER TABLE federation.pending_authorization
    RENAME CONSTRAINT pending_authorization_saml_answer TO pending_authorization_answer;
ALTER TABLE federation.pending_authorization
    RENAME CONSTRAINT pending_authorization_saml_claims TO pending_authorization_answer_claims;

-- Whether the address is vouched for: set with the subject, and only then.
ALTER TABLE federation.pending_authorization
    ADD COLUMN answer_email_verified boolean,
    ADD CONSTRAINT pending_authorization_answer_email_verified
    CHECK ((answer_email_verified IS NULL) = (answer_subject IS NULL));
