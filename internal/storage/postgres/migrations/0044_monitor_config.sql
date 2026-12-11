-- 0044: monitor kinds keep their configuration as JSON; probe results carry a
-- one-line detail. HTTP keeps its typed columns.
ALTER TABLE ping_monitors ADD COLUMN config TEXT NOT NULL DEFAULT '{}';
ALTER TABLE ping_events   ADD COLUMN detail TEXT NOT NULL DEFAULT '';
