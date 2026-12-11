-- Many-to-many: a host may be displayed under several projects (e.g. a VPS
-- shared by multiple customer projects). hosts.project_id remains the
-- authoritative owner for ALERT evaluation; this table only widens visibility.
CREATE TABLE host_project_links (
  org_id     TEXT NOT NULL,
  agent_id   TEXT NOT NULL,
  project_id TEXT NOT NULL,
  linked_at  TEXT NOT NULL,
  PRIMARY KEY (org_id, agent_id, project_id)
);

CREATE INDEX idx_host_project_links_project
  ON host_project_links(org_id, project_id, agent_id);
