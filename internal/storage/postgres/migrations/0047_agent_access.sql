-- 0047_agent_access.sql — agent keys, the Lens secret and the agent audit log.
-- Same tables as the SQLite
-- migration of the same number; see its header for what each one holds.
--
-- RLS: all three new tables carry org_id and are tenant data. 0036 grants
-- privileges on future tables through ALTER DEFAULT PRIVILEGES, so only the
-- policies are needed, on the shared kissops_current_org() predicate (0037),
-- exactly as 0042 does. agent_keys is still reachable before an org is known:
-- LookupAgentKeyByHash runs on the admin pool, like every other credential
-- lookup. retention_policies already has its policy.

CREATE TABLE agent_keys (
    id            TEXT PRIMARY KEY,
    org_id        TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    prefix        TEXT NOT NULL,
    hash          TEXT NOT NULL UNIQUE,
    project_ids   TEXT NOT NULL,
    signals       TEXT NOT NULL,
    access        TEXT NOT NULL,
    privacy       TEXT NOT NULL,
    created_by    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    last_used_at  TEXT,
    revoked_at    TEXT,
    revoked_by    TEXT,
    revoke_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_agent_keys_org_creator ON agent_keys (org_id, created_by);

CREATE TABLE org_privacy_secrets (
    org_id     TEXT PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
    secret     BYTEA NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE agent_audit (
    id               TEXT PRIMARY KEY,
    org_id           TEXT NOT NULL,
    key_id           TEXT NOT NULL,
    owner_user_id    TEXT NOT NULL,
    ts               TEXT NOT NULL,
    duration_ms      BIGINT NOT NULL DEFAULT 0,
    client           TEXT NOT NULL DEFAULT '',
    tool             TEXT NOT NULL DEFAULT '',
    method           TEXT NOT NULL,
    route            TEXT NOT NULL,
    project_id       TEXT NOT NULL DEFAULT '',
    input_json       TEXT NOT NULL DEFAULT '{}',
    output_gz        BYTEA,
    output_bytes     BIGINT NOT NULL DEFAULT 0,
    output_truncated INTEGER NOT NULL DEFAULT 0,
    output_sha256    TEXT NOT NULL DEFAULT '',
    row_count        INTEGER NOT NULL DEFAULT 0,
    status           INTEGER NOT NULL,
    prev_hash        TEXT NOT NULL DEFAULT '',
    row_hash         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_agent_audit_org_ts ON agent_audit (org_id, ts);
CREATE INDEX idx_agent_audit_org_key_ts ON agent_audit (org_id, key_id, ts);

ALTER TABLE retention_policies ADD COLUMN agent_audit_days INTEGER NOT NULL DEFAULT 30;

ALTER TABLE agent_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON agent_keys
    USING      (org_id = kissops_current_org())
    WITH CHECK (org_id = kissops_current_org());

ALTER TABLE org_privacy_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_privacy_secrets FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON org_privacy_secrets
    USING      (org_id = kissops_current_org())
    WITH CHECK (org_id = kissops_current_org());

ALTER TABLE agent_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON agent_audit
    USING      (org_id = kissops_current_org())
    WITH CHECK (org_id = kissops_current_org());
