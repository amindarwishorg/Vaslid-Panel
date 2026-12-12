-- v1.4.0 (W-16): every app device gets its own VPN credentials, next to the
-- user's (which external clients keep using through the subscription link).
-- Revoking or signing out one device removes only its credentials from the
-- nodes, at once; traffic, quota, speed and leases stay the user's.
-- vpn_secret and wg_private_key are sealed (secretbox) like the user's;
-- devices enrolled before this version get credentials at the panel's next
-- start (store.EnsureAppDeviceCreds).
ALTER TABLE app_devices ADD COLUMN vpn_uuid TEXT NOT NULL DEFAULT '';
ALTER TABLE app_devices ADD COLUMN vpn_secret TEXT NOT NULL DEFAULT '';
ALTER TABLE app_devices ADD COLUMN wg_private_key TEXT NOT NULL DEFAULT '';
ALTER TABLE app_devices ADD COLUMN wg_public_key TEXT NOT NULL DEFAULT '';
