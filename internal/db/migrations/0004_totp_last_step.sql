-- TOTP codes are single-use: the last accepted 30 s step per admin.
ALTER TABLE admins ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
