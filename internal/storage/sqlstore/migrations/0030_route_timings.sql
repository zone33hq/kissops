-- 0030_route_timings.sql
-- Per-(org, route, hour) render-latency aggregates for the /usage page.
--
-- Buckets are eleven separate additive columns rather than a JSON blob so the
-- flush can merge with a pure SQL upsert. In the SaaS topology N app instances
-- each hold their own in-memory RouteTimer and flush independently; additive
-- merge lets them converge on one row with no coordination and no
-- read-modify-write.
--
-- Bounds (ms), matching domain.LatencyBucketBounds:
--   b0<=5 b1<=10 b2<=25 b3<=50 b4<=100 b5<=250 b6<=500 b7<=1000 b8<=2500
--   b9<=5000 b10=+Inf
--
-- org_id is '' for authenticated users with no org membership, shown as one
-- row on /usage. It cannot mean "unauthenticated": the timing middleware sits
-- inside auth.RequireUser, so it only ever runs for requests that already
-- passed session auth.

CREATE TABLE IF NOT EXISTS route_timings_hourly (
  org_id       TEXT    NOT NULL,
  route        TEXT    NOT NULL,
  hour_bucket  TEXT    NOT NULL,
  sample_count INTEGER NOT NULL,
  sum_ms       INTEGER NOT NULL,
  max_ms       INTEGER NOT NULL,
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
  PRIMARY KEY (org_id, route, hour_bucket)
);

CREATE INDEX IF NOT EXISTS idx_route_timings_bucket
  ON route_timings_hourly(hour_bucket);

-- PRIMARY KEY (org_id, route, hour_bucket) puts hour_bucket third, so the
-- /usage page's `org_id = ? AND hour_bucket BETWEEN ? AND ?` query can only
-- use the org_id prefix of that key and has to filter every one of that org's
-- rows by hand for the time bound. This composite covers the query directly.
-- Free to add now (0028 has never shipped to a deployed environment); folded
-- into this migration rather than a new one so there is no window where the
-- unindexed version was ever live.
CREATE INDEX IF NOT EXISTS idx_route_timings_org_bucket
  ON route_timings_hourly(org_id, hour_bucket);
