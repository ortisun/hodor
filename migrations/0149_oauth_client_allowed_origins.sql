-- Issue-160: the origins of a client. The origins a program running in a
-- browser calls the token endpoint, the revocation endpoint and UserInfo
-- from, each a scheme, a host and a port written as a browser writes it.
-- See docs/architecture/contexts/oauth.md, "Allowed origins" and "Calls
-- from a browser on another origin", and Decision 0106.

ALTER TABLE oauth.client
    -- Compared byte for byte with the `Origin` a browser sends. Their shape
    -- is checked by the domain, as the rules of redirect addresses are.
    ADD COLUMN allowed_origins text[] COLLATE "C" NOT NULL DEFAULT '{}';

ALTER TABLE oauth.client
    ADD CONSTRAINT client_allowed_origins_bound CHECK (
        cardinality(allowed_origins) <= 10
        AND array_position(allowed_origins, NULL) IS NULL);

-- The clients of an origin, for the answer to a cross-origin request.
CREATE INDEX client_allowed_origins_idx
    ON oauth.client USING gin (allowed_origins);
