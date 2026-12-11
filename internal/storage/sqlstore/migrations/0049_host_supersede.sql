-- 0049_host_supersede.sql — a redeployed host (same hostname, new agent id)
-- replaces its silent predecessor instead of lingering as a second row.
--
-- replaced_by: agent_id of the successor; NULL means the row is a head and
-- shows in every "current hosts" listing. replaced_at: the successor's
-- first_seen, drawn as the redeploy marker on the host charts. Both are
-- cleared when the replaced agent reports again.
ALTER TABLE hosts ADD COLUMN replaced_by TEXT;
ALTER TABLE hosts ADD COLUMN replaced_at TEXT;
CREATE INDEX idx_hosts_project_hostname ON hosts(org_id, project_id, hostname);
