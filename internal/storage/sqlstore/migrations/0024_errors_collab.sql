-- 0024_errors_collab.sql
-- Error-group collaboration: extends error_groups with snooze, issue link, and
-- per-group alert-rule fields, and adds an audit timeline mirroring the alerts
-- collaboration pattern from 0022. The "ack" verb on the UI is implemented as a
-- self-assignment, so assigned_to is the canonical owner field; no separate
-- acked_at/acked_by columns are needed (this is the KISS shortcut over Sentry's
-- Open → Acknowledged → In Progress → Resolved state machine).

ALTER TABLE error_groups ADD COLUMN snoozed_until        TEXT;    -- ISO 8601 UTC, nullable
ALTER TABLE error_groups ADD COLUMN issue_url            TEXT;    -- free-form URL pasted by responder
ALTER TABLE error_groups ADD COLUMN alert_threshold      INTEGER; -- per-group threshold count
ALTER TABLE error_groups ADD COLUMN alert_window_minutes INTEGER; -- window for the threshold
ALTER TABLE error_groups ADD COLUMN alert_routing_key_id TEXT;    -- optional override; NULL = project default

CREATE INDEX idx_error_groups_threshold ON error_groups(org_id) WHERE alert_threshold IS NOT NULL;

CREATE TABLE error_group_timeline (
    id             TEXT PRIMARY KEY,
    org_id         TEXT NOT NULL,
    project_id     TEXT NOT NULL,
    group_key      TEXT NOT NULL,
    kind           TEXT NOT NULL,   -- 'assigned'|'unassigned'|'snoozed'|'unsnoozed'|'muted'|'unmuted'|'link_set'|'link_cleared'|'rule_set'|'rule_cleared'|'resolved'|'reopened'
    actor_user_id  TEXT,
    target_user_id TEXT,
    body           TEXT NOT NULL DEFAULT '', -- free-text (URL for link_set, "1h"/"24h" for snoozed, "T=10 W=5m" for rule_set)
    created_at     TEXT NOT NULL,
    FOREIGN KEY (org_id, project_id, group_key)
        REFERENCES error_groups(org_id, project_id, group_key) ON DELETE CASCADE
);
CREATE INDEX idx_error_group_timeline_group ON error_group_timeline(org_id, project_id, group_key, created_at DESC);
