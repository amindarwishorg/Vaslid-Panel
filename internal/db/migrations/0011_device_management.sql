-- v1.1.0 device management: an admin-given name and the OS version the
-- client itself states in its User-Agent ('' = not stated, never guessed).
ALTER TABLE sub_devices ADD COLUMN name TEXT NOT NULL DEFAULT '';
ALTER TABLE sub_devices ADD COLUMN os_version TEXT NOT NULL DEFAULT '';
