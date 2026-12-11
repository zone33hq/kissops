-- 0033_error_group_culprit.sql
-- Where a group was raised from: the topmost in-app stack frame, as
-- "file in function".
--
-- Two groups can share a normalized title and be genuinely distinct — same
-- exception raised from two code paths. Without the culprit the error list
-- shows what looks like a duplicated row, which is what a prospect reported
-- after twenty minutes on the demo. Derived at ingest from stack_frames_json,
-- so nothing new is stored that we did not already have.
--
-- Empty string, not NULL: every read path treats "" as "unknown" already, and
-- a NOT NULL default keeps the scan helpers free of another nullable.

ALTER TABLE error_groups ADD COLUMN culprit TEXT NOT NULL DEFAULT '';
