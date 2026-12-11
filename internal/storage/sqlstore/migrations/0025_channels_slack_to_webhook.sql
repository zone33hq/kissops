-- 0025_channels_slack_to_webhook.sql
--
-- Notification Channels revamp: fold the "slack" channel kind into "webhook"
-- using the new preset library. Existing slack rows (config_json was
-- {"url": "https://hooks.slack.com/…"}) are rewritten to the templated
-- webhook shape with preset_id="slack" so the editor's preset dropdown lights
-- up on the Slack option for migrated rows.
--
-- No schema change: notification_channels.kind is free-form TEXT and
-- config_json is a JSON BLOB. We just rewrite the rows.

UPDATE notification_channels
   SET kind        = 'webhook',
       config_json = json_object(
         'preset_id',    'slack',
         'method',       'POST',
         'url_template', json_extract(config_json, '$.url'),
         'headers_json', '[{"Key":"Content-Type","Value":"application/json"}]',
         'body_template','{"text": {{printf "*[%s]* %s\n%s\n%s" .Alert.Severity .Alert.Title .Alert.Summary .Alert.Link | json}}}'
       )
 WHERE kind = 'slack';
