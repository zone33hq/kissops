-- 0052_instance_events.sql — the server's own warnings and errors.
--
-- Instance-wide, not tenant data: no org_id. Bounded by the writer itself:
-- every write trims to the newest 200 rows and drops anything older than 30
-- days, so retention leaves the table alone. A repeat of the same site and
-- message within 60 s bumps repeats/last_at instead of inserting.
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
