CREATE TABLE error_groups (
    org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    group_key TEXT NOT NULL,
    title TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'open',
    assignee_user TEXT,
    PRIMARY KEY (org_id, project_id, group_key)
);

CREATE INDEX idx_error_groups_last_seen ON error_groups(org_id, project_id, last_seen DESC);

CREATE TABLE error_events (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    group_key TEXT NOT NULL,
    ts TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'error',
    platform TEXT,
    message TEXT NOT NULL,
    exc_type TEXT,
    exc_value TEXT,
    stack_frames_json BLOB NOT NULL,
    tags_json BLOB,
    extra_json BLOB,
    release TEXT,
    environment TEXT,
    server_name TEXT,
    FOREIGN KEY (org_id, project_id, group_key)
        REFERENCES error_groups(org_id, project_id, group_key) ON DELETE CASCADE
);

CREATE INDEX idx_error_events_group ON error_events(org_id, project_id, group_key, ts DESC);
