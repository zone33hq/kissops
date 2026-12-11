-- 0050_deploys.sql — one row per POST /v1/deploys call.
--
-- release is '' when the caller gave none; ListProjectReleases shows such a
-- row as "deploy". Rows are never updated or deleted by the app; a row is a
-- few bytes, so retention leaves the table alone.
CREATE TABLE deploys (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL,
    project_id  TEXT NOT NULL,
    release     TEXT NOT NULL DEFAULT '',
    deployed_at TEXT NOT NULL
);
CREATE INDEX idx_deploys_project_time ON deploys (org_id, project_id, deployed_at);
