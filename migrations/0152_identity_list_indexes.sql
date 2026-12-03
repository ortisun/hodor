-- Issue-163: the indexes the lists of the administration interface are
-- read by, each starting with the tenant. A text order and a search of the
-- start of a name are both in the C collation, the order of bytes that
-- ListQuery::select keeps in memory, so that one index serves both.
-- See docs/api/admin-conventions.md, "Lists", and
-- docs/architecture/contexts/identity.md, "Storage".

CREATE INDEX user_list_created_at
    ON identity."user" (tenant_id, created_at, id);

CREATE INDEX user_list_display_name
    ON identity."user" (tenant_id, (lower(coalesce(display_name, '')) COLLATE "C"), id);

CREATE INDEX user_identifier_list_prefix
    ON identity.user_identifier (tenant_id, (value_normalized COLLATE "C"));

CREATE INDEX group_list_name
    ON identity."group" (tenant_id, (name_normalized COLLATE "C"), id);

CREATE INDEX organization_list_name
    ON identity.organization (tenant_id, (name_normalized COLLATE "C"), id);
