-- Issue-182: the application a sign-in is made for, the one of the pending
-- authorization request the browser held when it started, which the
-- routing rules of that application are tried for. Absent when there is
-- none. An application of the OAuth context; deliberately not a foreign
-- key. See docs/architecture/contexts/authentication.md, "Routing".

ALTER TABLE authentication.transaction ADD COLUMN application_id uuid;
