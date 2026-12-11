-- 0047_agent_access.sql — agent keys, the Lens secret and the agent audit log.
--
-- agent_keys: a personal, expiring bearer credential for /api/v1/agent/*.
-- Only the SHA-256 of the "kagt_" token is stored. project_ids and signals
-- are JSON arrays. access holds read|triage; 'propose' is reserved and refused
-- by the application, not by a CHECK, so the enterprise spec needs no table
-- rebuild. Keys are revoked, never deleted.
--
-- org_privacy_secrets: one 32-byte HMAC secret per org, created on first use,
-- that keys Lens tokens.
--
-- agent_audit: one row per agent call, with the gzip of the exact response
-- body (capped at 256 KB raw). prev_hash and row_hash stay empty until the
-- enterprise tamper-evidence chain fills them. No foreign keys: rows outlive
-- their key's revocation and are only removed by retention, in batches.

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
    secret     BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE agent_audit (
    id               TEXT PRIMARY KEY,
    org_id           TEXT NOT NULL,
    key_id           TEXT NOT NULL,
    owner_user_id    TEXT NOT NULL,
    ts               TEXT NOT NULL,
    duration_ms      INTEGER NOT NULL DEFAULT 0,
    client           TEXT NOT NULL DEFAULT '',
    tool             TEXT NOT NULL DEFAULT '',
    method           TEXT NOT NULL,
    route            TEXT NOT NULL,
    project_id       TEXT NOT NULL DEFAULT '',
    input_json       TEXT NOT NULL DEFAULT '{}',
    output_gz        BLOB,
    output_bytes     INTEGER NOT NULL DEFAULT 0,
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
