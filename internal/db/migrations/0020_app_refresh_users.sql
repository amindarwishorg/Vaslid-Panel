-- v1.8.0: refresh per user. cfg_rev_wanted: a revision asked of this
-- device alone (the admin's "retry" for one user), on top of the global
-- request; cfg_fetched_at / cfg_version: when the device last fetched its
-- endpoints and the digest it got (the panel compares it with the current
-- one: "updated" only for a device that has the current configuration).
-- Old panels ignore the columns.
ALTER TABLE app_devices ADD COLUMN cfg_rev_wanted INTEGER NOT NULL DEFAULT 0;
ALTER TABLE app_devices ADD COLUMN cfg_fetched_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE app_devices ADD COLUMN cfg_version TEXT NOT NULL DEFAULT '';
