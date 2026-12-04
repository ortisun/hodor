-- The OAuth context: a claim mapper may read a person's custom attribute.
-- Migration 0158 gave people custom attributes and the claim mapper the
-- source `custom_attribute`, but the check of `oauth.claim_mapper` still
-- named the five sources before it, so saving such a mapper failed.
-- See docs/architecture/contexts/oauth.md, "Claim mappers".

ALTER TABLE oauth.claim_mapper
    DROP CONSTRAINT claim_mapper_source_known,
    ADD CONSTRAINT claim_mapper_source_known CHECK (
        jsonb_typeof(source) = 'object'
        AND source ->> 'kind' IN (
            'attribute', 'groups', 'group_member', 'organization', 'constant', 'custom_attribute'));
