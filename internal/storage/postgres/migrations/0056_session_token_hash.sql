-- 0056_session_token_hash.sql — same statements as the SQLite migration of
-- the same number; see its header for the rationale. Sessions are stored by
-- hex(sha256(token)); existing rows hold raw tokens and are deleted, so every
-- user signs in again once after the upgrade.
--
-- sessions carries no org_id and its grant is revoked from the app role
-- (0036); migrations run on the admin pool, so the DELETE reaches every row.
DELETE FROM sessions;
ALTER TABLE sessions RENAME COLUMN token TO token_hash;
