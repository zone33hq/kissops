-- TLS expiry tracking for uptime monitors with https URLs.
-- NULL = unknown, not-yet-probed, or non-HTTPS target.
ALTER TABLE ping_monitors ADD COLUMN tls_expires_at TEXT;
