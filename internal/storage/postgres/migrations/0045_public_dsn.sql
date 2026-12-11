-- 0044_public_dsn.sql — a second ingest-token kind for browsers.
--
-- A project's DSN carries its ingest token, and that token also opens alerts,
-- resolves them, writes audit logs, reports backups and pings monitors. A
-- browser bundle cannot hold it. kind = 'public' marks a token that the two
-- Sentry routes accept for error events only and every other ingest route
-- refuses.
--
-- allowed_origins is a comma-separated list of exact origins or *.host
-- wildcards a public token accepts an Origin header from; empty means any.
-- name is a human label ("web", "ios") and the handle kissops apply keys on.
-- browser_misuse_at/origin record the last time a SERVER token was presented
-- by a browser (the tripwire, D2); the evaluator turns a non-null value into
-- a warning alert, and rotation clears it because revoked tokens are not
-- listed.
--
-- Existing rows default to kind = 'server', so nothing changes for them.
-- Shared schema, byte-for-byte the same in both engines.

ALTER TABLE ingest_tokens ADD COLUMN kind TEXT NOT NULL DEFAULT 'server';
ALTER TABLE ingest_tokens ADD COLUMN name TEXT NOT NULL DEFAULT '';
ALTER TABLE ingest_tokens ADD COLUMN allowed_origins TEXT NOT NULL DEFAULT '';
ALTER TABLE ingest_tokens ADD COLUMN browser_misuse_at TEXT;
ALTER TABLE ingest_tokens ADD COLUMN browser_misuse_origin TEXT NOT NULL DEFAULT '';
