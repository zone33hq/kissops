-- 0052_instance_events.sql — the server's own warnings and errors. Same table
-- as the SQLite migration of the same number; see its header.
--
-- Instance-wide like storage_profile_*: no org_id, no policy, and the tenant
-- role gets no grant (0036 hands it DML on future tables through ALTER DEFAULT
-- PRIVILEGES, so the grant must be taken back). The app reaches it only
-- through DB.Sys(), on the privileged pool.
CREATE TABLE instance_events (
    id       TEXT PRIMARY KEY,
    at       TEXT NOT NULL,
    last_at  TEXT NOT NULL,
    level    TEXT NOT NULL,
    site     TEXT NOT NULL,
    msg      TEXT NOT NULL,
    attrs    TEXT NOT NULL DEFAULT '{}',
    repeats  INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX idx_instance_events_last_at ON instance_events (last_at);
CREATE INDEX idx_instance_events_site_msg ON instance_events (site, msg, last_at);
CREATE INDEX idx_instance_events_level ON instance_events (level, last_at);

REVOKE ALL ON instance_events FROM kissops_app;
