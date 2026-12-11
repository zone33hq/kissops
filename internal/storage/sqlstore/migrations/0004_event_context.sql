ALTER TABLE error_events ADD COLUMN request_json BLOB;
ALTER TABLE error_events ADD COLUMN user_json BLOB;
ALTER TABLE error_events ADD COLUMN breadcrumbs_json BLOB;
