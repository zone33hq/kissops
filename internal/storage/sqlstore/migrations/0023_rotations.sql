-- 0023_rotations.sql
-- On-Call Rotations ("Playlist Model"):
--   * rotations.user_ids_json is an ORDERED JSON array of UserIDs; the
--     position is the playlist index, and "current on-call" is computed
--     from anchor_at + cadence + len(roster) via modulo math (no shift
--     table, no DST math, no calendar pre-generation).
--   * rotation_overrides backs the "Take the Pager" button. Overlapping
--     active overrides resolve to MAX(created_at). cancelled_at soft-cancels
--     for audit; the resolver ignores cancelled rows.
--   * Rotations are org-scoped (no project_id). The future "workspace"
--     layer will be where multi-team / B2B2B scoping lives.

CREATE TABLE rotations (
    id            TEXT PRIMARY KEY,
    org_id        TEXT NOT NULL,
    name          TEXT NOT NULL,
    cadence       TEXT NOT NULL,             -- 'weekly' | 'daily'
    handoff_day   TEXT NOT NULL DEFAULT '',  -- '' for daily; 'monday'..'sunday' for weekly
    handoff_time  TEXT NOT NULL,             -- 'HH:MM' in the rotation's tz, for display
    timezone      TEXT NOT NULL,             -- IANA, e.g. 'Europe/Paris'
    anchor_at     TEXT NOT NULL,             -- RFC3339 UTC instant: when shift 1 began
    user_ids_json BLOB NOT NULL,             -- ordered JSON array of UserIDs
    created_at    TEXT NOT NULL
);
CREATE INDEX idx_rotations_org ON rotations(org_id);

CREATE TABLE rotation_overrides (
    id           TEXT PRIMARY KEY,
    rotation_id  TEXT NOT NULL REFERENCES rotations(id) ON DELETE CASCADE,
    org_id       TEXT NOT NULL,
    user_id      TEXT NOT NULL,
    starts_at    TEXT NOT NULL,
    ends_at      TEXT NOT NULL,
    created_by   TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    cancelled_at TEXT
);
CREATE INDEX idx_rotation_overrides_active ON rotation_overrides(rotation_id, ends_at);
