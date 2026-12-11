-- Per-project alert snooze. When set in the future, the notifier suppresses
-- all channel fanout for alerts owned by this project. Alerts still get
-- inserted into the alerts table — only notifications are silenced.
ALTER TABLE projects ADD COLUMN snoozed_until TEXT;
