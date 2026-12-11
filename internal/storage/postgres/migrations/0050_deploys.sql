-- 0050_deploys.sql — one row per POST /v1/deploys call.
-- Same table as the SQLite migration
-- of the same number; see its header.
--
-- RLS: org_id makes this tenant data. 0036 grants privileges on future tables
-- through ALTER DEFAULT PRIVILEGES, so only the policy is needed, written
-- exactly like 0047's.
CREATE TABLE deploys (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL,
    project_id  TEXT NOT NULL,
    release     TEXT NOT NULL DEFAULT '',
    deployed_at TEXT NOT NULL
);
CREATE INDEX idx_deploys_project_time ON deploys (org_id, project_id, deployed_at);

ALTER TABLE deploys ENABLE ROW LEVEL SECURITY;
ALTER TABLE deploys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON deploys
    USING      (org_id = kissops_current_org())
    WITH CHECK (org_id = kissops_current_org());
