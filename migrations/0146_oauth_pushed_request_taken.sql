-- A pushed request whose reference was used is kept, taken, until its life
-- ends, so that a second use of the reference is answered at its redirect
-- address in the response mode it named, JARM included. Taking it sets
-- taken_at instead of removing it; the cleanup job removes it when it
-- expires, as before. A request kept for a browser is never taken.
-- See docs/architecture/contexts/oauth.md, "Using the reference", and
-- docs/decisions/0103-what-the-fapi-plans-asked-of-hodor.md.

ALTER TABLE oauth.authorization_request
    ADD COLUMN taken_at timestamptz,
    ADD CONSTRAINT authorization_request_taken_only_pushed CHECK (
        taken_at IS NULL OR reference_hash IS NOT NULL);
