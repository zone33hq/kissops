-- 0016_policy_routing.sql
-- Per-project + per-routing-key policy routing.
--
-- Each alert opens with a policy_id resolved in this order:
--   1. routing_key.policy_id (external alerts only)
--   2. project.policy_id      (every alert has a project)
--   3. org default            (the is_default=1 policy)
--
-- Nullable on projects/routing_keys means "fall through". Always set on alerts
-- so the escalator can read it directly without re-resolving each tick.

ALTER TABLE projects     ADD COLUMN policy_id TEXT;
ALTER TABLE routing_keys ADD COLUMN policy_id TEXT;
ALTER TABLE alerts       ADD COLUMN policy_id TEXT;
