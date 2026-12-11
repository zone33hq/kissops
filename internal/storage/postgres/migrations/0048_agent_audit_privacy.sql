-- 0048_agent_audit_privacy.sql — whether an audited call's output was
-- pseudonymized or raw. The key's grant cannot say it after the
-- fact: a raw key whose owner lost admin sent tokens. Empty on rows written
-- before this migration. agent_audit keeps its RLS policy from 0047.
ALTER TABLE agent_audit ADD COLUMN privacy TEXT NOT NULL DEFAULT '';
