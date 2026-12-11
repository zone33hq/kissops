-- 0051_ping_rollup_daily.sql
-- Per-(org, monitor, UTC day) uptime and latency aggregates: the 90-day SLA
-- figure on the public status page and the 90d column on the monitors list.
--
-- Why a rollup at all: ping_events is pruned at PingsDays (default 14), so the
-- 90-cell history bar on every status page was reading days that had already
-- been deleted. Keeping raw rows for 90 days instead would be ~130k rows per
-- monitor on the single SQLite connection the daily prune already stalls.
--
-- Written incrementally by EventStore.RecordPing, in the same transaction as
-- the ping_events insert — additive counters, so there is no read-modify-write
-- and N SaaS app instances converge on the same row with no coordination (the
-- same reason route_timings_hourly in 0030 is shaped this way).
-- RollupPingsBetween recomputes a range from raw with ABSOLUTE values, as the
-- backfill-and-repair path; it is not on the write path.
--
-- Latency columns count SUCCESSFUL probes only: a 10s timeout would otherwise
-- dominate p95. oks+fails is the availability denominator; sum_ms/max_ms/b*
-- describe the oks alone.
--
-- Bounds (ms), matching domain.LatencyBucketBounds:
--   b0<=5 b1<=10 b2<=25 b3<=50 b4<=100 b5<=250 b6<=500 b7<=1000 b8<=2500
--   b9<=5000 b10=+Inf
--
-- day is a 'yyyy-mm-dd' UTC string, computed in Go on the write path so no
-- dialect date function is needed there.

CREATE TABLE IF NOT EXISTS ping_rollup_daily (
  org_id     TEXT    NOT NULL,
  monitor_id TEXT    NOT NULL,
  day        TEXT    NOT NULL,
  oks        INTEGER NOT NULL DEFAULT 0,
  fails      INTEGER NOT NULL DEFAULT 0,
  sum_ms     INTEGER NOT NULL DEFAULT 0,
  max_ms     INTEGER NOT NULL DEFAULT 0,
  b0  INTEGER NOT NULL DEFAULT 0,
  b1  INTEGER NOT NULL DEFAULT 0,
  b2  INTEGER NOT NULL DEFAULT 0,
  b3  INTEGER NOT NULL DEFAULT 0,
  b4  INTEGER NOT NULL DEFAULT 0,
  b5  INTEGER NOT NULL DEFAULT 0,
  b6  INTEGER NOT NULL DEFAULT 0,
  b7  INTEGER NOT NULL DEFAULT 0,
  b8  INTEGER NOT NULL DEFAULT 0,
  b9  INTEGER NOT NULL DEFAULT 0,
  b10 INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (org_id, monitor_id, day)
);

-- The PK puts day third, so "every monitor of this org over the last 90 days"
-- — what both the monitors list and the status page ask — can only use the
-- org_id prefix and would filter the rest by hand. Same fix as 0030's
-- idx_route_timings_org_bucket.
CREATE INDEX IF NOT EXISTS idx_ping_rollup_org_day
  ON ping_rollup_daily(org_id, day);

-- Retention for the rollup itself, in days: 400 by default, matching
-- domain.DefaultSelfHosted, so existing orgs adopt it without an admin
-- touching anything. The 0028 lesson: a RetentionPolicy field with no column
-- reads back as 0, and 0 means "never prune" to the pruner.
ALTER TABLE retention_policies ADD COLUMN ping_rollup_days INTEGER NOT NULL DEFAULT 400;

-- Optional per-monitor SLO target as a percentage (99.95 = 99.95%). NULL means
-- "no target set": the uptime figure is still shown, just without an error
-- budget next to it.
ALTER TABLE ping_monitors ADD COLUMN slo_target REAL;

-- RLS: ping_rollup_daily is tenant data. 0036 grants privileges on future
-- tables through ALTER DEFAULT PRIVILEGES, so only the policy is needed here.
-- kissops_current_org() (0037) nullif's app.org_id back to NULL when unscoped,
-- so an unscoped connection matches nothing instead of matching org_id = ''.
ALTER TABLE ping_rollup_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE ping_rollup_daily FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ping_rollup_daily
    USING      (org_id = kissops_current_org())
    WITH CHECK (org_id = kissops_current_org());
