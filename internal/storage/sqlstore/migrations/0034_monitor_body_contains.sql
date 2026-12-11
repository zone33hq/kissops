-- 0034_monitor_body_contains.sql
-- Optional content assertion for uptime probes.
--
-- "un WordPress cassé renvoie souvent 200" — an HTTP status alone does not
-- tell you the page still works. A broken theme, a failed deploy or a database
-- error page all answer 200 while the site is unusable to a visitor.
--
-- One optional substring, not a scripting surface: multi-step scenarios,
-- regexes and assertion DSLs are what synthetic-monitoring products are, and
-- none of them is needed to catch the failure people actually hit. Empty string
-- means no assertion, which is every existing monitor.

ALTER TABLE ping_monitors ADD COLUMN body_contains TEXT NOT NULL DEFAULT '';
