-- 0015_escalation_stages.sql
-- Phase B: multi-stage time-delayed escalation.
--
-- Schema changes:
--   alerts: add stage_cursor (which stage to fire next) + last_stage_fired_at
--           (idempotence — don't re-fire the same stage). last_notified_at is
--           deprecated; it stays in schema for one release for safety but the
--           escalator no longer reads or writes it.
--   escalation_policies: add stages_json holding an ordered array of stages.
--           Each stage: {delay_seconds:int, channel_ids:[]string, user_ids:[]string}.
--           channel_ids_json stays for one release as a safety net; the new
--           code path reads/writes stages_json exclusively.

ALTER TABLE alerts ADD COLUMN stage_cursor INTEGER NOT NULL DEFAULT 0;
ALTER TABLE alerts ADD COLUMN last_stage_fired_at TEXT;

ALTER TABLE escalation_policies ADD COLUMN stages_json BLOB;

-- Backfill: every existing policy becomes a single-stage policy with delay=0
-- and the existing channel list. The empty-array case is handled by
-- channel_ids_json being NULL or '[]'.
UPDATE escalation_policies
   SET stages_json = json_array(json_object(
       'delay_seconds', 0,
       'channel_ids',   COALESCE(json(channel_ids_json), json_array()),
       'user_ids',      json_array()
   ))
 WHERE stages_json IS NULL;

-- Shim trigger: auto-populate stages_json on INSERT when the caller (e.g.
-- Phase A bootstrap / UpsertEscalationPolicy) does not yet set stages_json.
-- Removed once Task 10 updates UpsertEscalationPolicy to write stages_json
-- directly; at that point this trigger becomes a no-op and can be dropped.
CREATE TRIGGER IF NOT EXISTS trg_escalation_policies_stages_backfill
AFTER INSERT ON escalation_policies
FOR EACH ROW
WHEN NEW.stages_json IS NULL
BEGIN
    UPDATE escalation_policies
       SET stages_json = json_array(json_object(
               'delay_seconds', 0,
               'channel_ids',   COALESCE(json(NEW.channel_ids_json), json_array()),
               'user_ids',      json_array()
           ))
     WHERE id = NEW.id;
END;
