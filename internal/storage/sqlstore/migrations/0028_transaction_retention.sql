-- 0028_transaction_retention.sql
-- domain.RetentionPolicy has carried TransactionsRawDays (default 2) and
-- TransactionsRollupDays (default 30) since transactions shipped, but no
-- migration ever created the columns. GetRetentionPolicy therefore always
-- returned 0 for both, and prune.go skipped `DELETE FROM transaction_events`
-- and the rollup prune on every single run — cut(0) yields a zero cutoff,
-- which the job loop treats as "disabled".
--
-- Consequence on the test VM: 1,255,301 raw rows going back to project
-- creation, of which 1,239,210 (98.7%) should already have been deleted.
--
-- Defaults match domain.DefaultSelfHosted so existing orgs adopt the intended
-- policy without an admin touching anything.

ALTER TABLE retention_policies ADD COLUMN transactions_raw_days    INTEGER NOT NULL DEFAULT 2;
ALTER TABLE retention_policies ADD COLUMN transactions_rollup_days INTEGER NOT NULL DEFAULT 30;
