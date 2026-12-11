-- 0056_session_token_hash.sql
--
-- Sessions are stored by hex(sha256(token)) instead of the raw cookie value,
-- the same way API keys are: a leaked database copy (a backup, a support
-- bundle, a read-only SQL injection) no longer hands out live sessions.
--
-- The existing rows hold raw tokens and cannot be converted in SQL portably,
-- so they are deleted: everyone signs in again once after the upgrade.
DELETE FROM sessions;
ALTER TABLE sessions RENAME COLUMN token TO token_hash;
