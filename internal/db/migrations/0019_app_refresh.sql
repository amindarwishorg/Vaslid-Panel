-- v1.7.0: "refresh every user's protocols" (X-11). The revision each app
-- device fetched (/config) and the one it reports applied (/state), and the
-- error of a failed apply. A device whose app predates v1.7.0 never reports
-- (status "unsupported"). Old panels ignore the columns.
ALTER TABLE app_devices ADD COLUMN cfg_rev_received INTEGER NOT NULL DEFAULT 0;
ALTER TABLE app_devices ADD COLUMN cfg_rev_applied INTEGER NOT NULL DEFAULT 0;
ALTER TABLE app_devices ADD COLUMN cfg_rev_error TEXT NOT NULL DEFAULT '';
ALTER TABLE app_devices ADD COLUMN cfg_rev_at INTEGER NOT NULL DEFAULT 0;
