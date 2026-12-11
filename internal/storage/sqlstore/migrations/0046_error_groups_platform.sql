-- 0045_error_groups_platform.sql — the errors list filters by source.
--
-- platform lives on error_events; the list reads error_groups and must not
-- join events to answer "browser or server". The group takes the platform of
-- its latest event, which is the same for every event of a group in practice
-- (a group key never mixes a Python and a JavaScript stack). Existing groups
-- get '' and self-heal on their next event (token-model spec, D10).
--
-- One case does mix: a stackless event (captureMessage) has no frames to key
-- on, so the same text from a server SDK and from a browser lands in one
-- group, and the group shows whichever sent last — a public key can flip it.
-- Accepted: the alternative is a second grouping dimension, which is the
-- Sentry Trap.
--
-- Shared schema, byte-for-byte the same in both engines.

ALTER TABLE error_groups ADD COLUMN platform TEXT NOT NULL DEFAULT '';
