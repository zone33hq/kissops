-- Add a server-wide sequential integer to each project, used as the
-- project portion of Sentry-compatible DSNs. Sentry SDKs hard-require this
-- to be a positive integer (regex \d+), so we generate it explicitly rather
-- than reusing the opaque text Project.ID.
ALTER TABLE projects ADD COLUMN dsn_id INTEGER NOT NULL DEFAULT 0;

-- Backfill: assign each existing project its ROWID as the DSN id. ROWID is
-- guaranteed unique per table in SQLite.
UPDATE projects SET dsn_id = ROWID;

CREATE UNIQUE INDEX idx_projects_dsn_id ON projects(dsn_id);
