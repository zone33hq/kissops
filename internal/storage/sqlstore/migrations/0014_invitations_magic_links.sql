-- 0014_invitations_magic_links.sql
-- KISS user management: email invitations (7d TTL) + magic-link login (15min TTL).

CREATE TABLE invitations (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL,
    email       TEXT NOT NULL,
    role        TEXT NOT NULL DEFAULT 'responder',  -- owner|admin|responder|viewer
    token       TEXT NOT NULL UNIQUE,
    invited_by  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,   -- default 7 days from created_at, set by app layer
    accepted_at TEXT,
    accepted_by TEXT,
    revoked_at  TEXT
);
CREATE INDEX idx_invitations_org_pending   ON invitations(org_id) WHERE accepted_at IS NULL AND revoked_at IS NULL;
CREATE INDEX idx_invitations_email_pending ON invitations(email)  WHERE accepted_at IS NULL AND revoked_at IS NULL;

CREATE TABLE magic_links (
    token       TEXT PRIMARY KEY,
    email       TEXT NOT NULL,
    user_id     TEXT,             -- resolved at create time if user exists; nil otherwise
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,    -- default 15 minutes from created_at, set by app layer
    consumed_at TEXT
);
CREATE INDEX idx_magic_links_email ON magic_links(email);
