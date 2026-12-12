-- v1.4.0: speed limit scope per user (docs/v1.4.0-plan.md W-10).
-- "node": the limit applies on every node separately; "total": one limit
-- for the user across every node, IP, protocol and device (shared by
-- demand). Existing users keep the scope the panel applied to them before
-- (the panel-wide setting, "node" when unset). The panel-wide setting
-- becomes the default for NEW users and is set to "total": earlier panels
-- stored "node" as a default at setup, so a stored value is not an
-- administrator's choice; existing users are not affected by it, and the
-- administrator can set it back in Settings (upgrade notes).
ALTER TABLE users ADD COLUMN speed_scope TEXT NOT NULL DEFAULT '';
UPDATE users SET speed_scope = COALESCE((SELECT value FROM settings WHERE key='speed_limit_scope' AND value IN ('node','total')), 'node');
INSERT INTO settings(key, value) VALUES('speed_limit_scope', 'total')
    ON CONFLICT(key) DO UPDATE SET value = 'total';
