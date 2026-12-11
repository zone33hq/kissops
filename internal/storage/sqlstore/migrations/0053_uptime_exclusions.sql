-- 0053_uptime_exclusions.sql
-- Declared maintenance is excluded from the availability figure, and both
-- kinds of exclusion are counted so they can be published.
--
-- counted=0 marks a probe taken while its project was snoozed — the same
-- project snooze that already suppresses alert notifications (escalator.go).
-- The sample keeps its true status: a failure during maintenance is still a
-- failure in the warroom, in the monitor's history and to the pager. Only the
-- SLA denominator ignores it. Both ok and fail samples inside the window are
-- excluded, because dropping only the failures would bias the figure upward,
-- which is the lie this whole design exists to avoid.
--
-- The flag is written when the probe runs and is never applied retroactively:
-- a snooze set after a failure was recorded changes nothing. That is what
-- stops a deploy snooze from becoming a retroactive excuse, and it falls out
-- of the design rather than needing a rule.
ALTER TABLE ping_events ADD COLUMN counted INTEGER NOT NULL DEFAULT 1;

-- Two exclusion counters on the rollup, so the status page can disclose them
-- without scanning raw events:
--   unmeasured  — probes that never got an answer from the target (our deploy
--                 cancelled it, our egress policy refused it, our kind
--                 panicked): status 'unknown'.
--   maintenance — probes inside a declared window: counted=0.
-- Neither is in oks+fails. A figure with hidden exclusions is worth less than
-- no figure, so these exist to be printed, not just to balance the books.
ALTER TABLE ping_rollup_daily ADD COLUMN unmeasured  INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ping_rollup_daily ADD COLUMN maintenance INTEGER NOT NULL DEFAULT 0;
