-- v1.3.0: Vaslid VPN app (docs/app.md). Login codes, app devices with
-- device-bound credentials, tokens, APK releases and download limits.
-- Additive only: older panels ignore these tables (rollback keeps them).

-- One row per user that has (or had) app access. The login code is stored
-- as a keyed HMAC for lookup (the key is sealed with the master key) and as
-- a sealed copy for display; never in plain text.
CREATE TABLE app_access (
    user_id          INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    code_hash        TEXT UNIQUE,                    -- NULL = no code
    code_sealed      TEXT NOT NULL DEFAULT '',
    code_enabled     INTEGER NOT NULL DEFAULT 1,
    code_visible     INTEGER NOT NULL DEFAULT -1,    -- -1 = panel default
    code_expires_at  INTEGER,                        -- NULL = no expiry
    code_created_at  INTEGER,
    login_limit      INTEGER NOT NULL DEFAULT -1,    -- -1 = default, 0 = unlimited
    login_count      INTEGER NOT NULL DEFAULT 0,     -- successful enrolments with a code
    max_devices      INTEGER NOT NULL DEFAULT -1,    -- registered app devices
    max_sessions     INTEGER NOT NULL DEFAULT -1,    -- concurrent app connections
    download_limit   INTEGER NOT NULL DEFAULT -1,    -- APK downloads per day
    app_enabled      INTEGER NOT NULL DEFAULT 1,
    updated_at       INTEGER NOT NULL
);

-- An installation of the app, identified by its own key (EC P-256 in the
-- Android Keystore), never by hardware identifiers.
CREATE TABLE app_devices (
    id               INTEGER PRIMARY KEY,
    user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_id           TEXT NOT NULL UNIQUE,           -- sha256(SPKI) hex
    public_key       TEXT NOT NULL,                  -- SPKI DER, base64
    name             TEXT NOT NULL DEFAULT '',
    os_version       TEXT NOT NULL DEFAULT '',
    app_version      TEXT NOT NULL DEFAULT '',
    app_build        INTEGER NOT NULL DEFAULT 0,
    flavor           TEXT NOT NULL DEFAULT '',
    confidence       TEXT NOT NULL DEFAULT 'software', -- strongbox|tee|software
    attestation      TEXT NOT NULL DEFAULT '',        -- short verification note
    session_version  INTEGER NOT NULL DEFAULT 1,      -- bumped by force logout / rotation
    created_at       INTEGER NOT NULL,
    last_seen_at     INTEGER,
    last_ip          TEXT NOT NULL DEFAULT '',
    vpn_state        TEXT NOT NULL DEFAULT '',        -- last state the app reported
    vpn_protocol     TEXT NOT NULL DEFAULT '',
    vpn_host_id      INTEGER,
    vpn_at           INTEGER,
    revoked_at       INTEGER,
    revoke_reason    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_app_devices_user ON app_devices(user_id);

-- Opaque bearer tokens, stored as sha256. Refresh tokens rotate; presenting
-- a rotated one again revokes the device (theft detection).
CREATE TABLE app_tokens (
    id               INTEGER PRIMARY KEY,
    device_id        INTEGER NOT NULL REFERENCES app_devices(id) ON DELETE CASCADE,
    kind             TEXT NOT NULL,                  -- access|refresh
    hash             TEXT NOT NULL UNIQUE,
    session_version  INTEGER NOT NULL,
    expires_at       INTEGER NOT NULL,
    used_at          INTEGER,
    created_at       INTEGER NOT NULL
);
CREATE INDEX idx_app_tokens_device ON app_tokens(device_id);
CREATE INDEX idx_app_tokens_expiry ON app_tokens(expires_at);

-- APK releases served by this panel (the file lives in the data directory).
CREATE TABLE app_releases (
    id               INTEGER PRIMARY KEY,
    version_name     TEXT NOT NULL,
    version_code     INTEGER NOT NULL,
    flavor           TEXT NOT NULL DEFAULT 'direct',
    sha256           TEXT NOT NULL,
    size             INTEGER NOT NULL,
    signer_sha256    TEXT NOT NULL,
    min_sdk          INTEGER NOT NULL DEFAULT 0,
    notes_fa         TEXT NOT NULL DEFAULT '',
    notes_en         TEXT NOT NULL DEFAULT '',
    file_name        TEXT NOT NULL,
    active           INTEGER NOT NULL DEFAULT 0,
    mandatory        INTEGER NOT NULL DEFAULT 0,
    released_at      INTEGER NOT NULL,
    created_at       INTEGER NOT NULL,
    UNIQUE(flavor, version_code)
);

-- Daily APK download counters: scope 'user', 'ip:<addr>' or 'dev:<id>'.
CREATE TABLE app_download_counts (
    user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    day              TEXT NOT NULL,
    scope            TEXT NOT NULL,
    count            INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, day, scope)
);

-- Short-lived download tickets (sha256 of the ticket). A ticket is counted
-- once, when its first byte range is served; range/resume requests of the
-- same ticket are free.
CREATE TABLE app_download_tickets (
    hash             TEXT PRIMARY KEY,
    user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    release_id       INTEGER NOT NULL,
    ip               TEXT NOT NULL DEFAULT '',
    browser_id       TEXT NOT NULL DEFAULT '',
    counted          INTEGER NOT NULL DEFAULT 0,
    bytes_served     INTEGER NOT NULL DEFAULT 0,
    expires_at       INTEGER NOT NULL,
    created_at       INTEGER NOT NULL
);

-- App security and download events (no secrets, no codes).
CREATE TABLE app_events (
    id               INTEGER PRIMARY KEY,
    at               INTEGER NOT NULL,
    kind             TEXT NOT NULL,
    user_id          INTEGER,
    device_id        INTEGER,
    ip               TEXT NOT NULL DEFAULT '',
    detail           TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_app_events_at ON app_events(at);
CREATE INDEX idx_app_events_user ON app_events(user_id);

-- Approximate location of each pool IP (JSON: country, region, city,
-- postal, lat, lon, accuracy_km, source, at, manual). Filled by a lookup of
-- the panel's own node addresses (no user data), editable by the admin;
-- used by the app's optional "sync location with the VPN IP".
ALTER TABLE node_ips ADD COLUMN geo TEXT NOT NULL DEFAULT '';
