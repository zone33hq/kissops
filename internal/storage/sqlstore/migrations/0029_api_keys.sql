-- 0029_api_keys.sql
-- Machine-to-machine API keys for the management API (the `kissops` CLI / CI).
--   * Org-scoped bearer credentials; presented as `Authorization: Bearer kops_…`.
--   * Only the SHA-256 hash is stored — the plaintext is shown once at creation.
--   * `prefix` is the leading chars of the plaintext, kept for human-readable
--     identification in key lists (never enough to reconstruct the secret).
--   * last_used_at is a best-effort touch on each authenticated request.

CREATE TABLE api_keys (
    id           TEXT PRIMARY KEY,
    org_id       TEXT NOT NULL,
    name         TEXT NOT NULL,
    prefix       TEXT NOT NULL,
    hash         TEXT NOT NULL UNIQUE,
    created_at   TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at   TEXT
);
CREATE INDEX idx_api_keys_org ON api_keys(org_id);
