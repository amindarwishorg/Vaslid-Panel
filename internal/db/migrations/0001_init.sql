-- Vaslid Panel initial schema. Times are unix seconds (UTC), sizes are bytes.

CREATE TABLE admins (
    id              INTEGER PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash   TEXT NOT NULL,
    is_owner        INTEGER NOT NULL DEFAULT 0,
    permissions     TEXT NOT NULL DEFAULT '[]',
    totp_secret     TEXT NOT NULL DEFAULT '',   -- sealed
    totp_pending    TEXT NOT NULL DEFAULT '',   -- sealed, during enrolment
    totp_enabled    INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    last_login_at   INTEGER
);

CREATE TABLE admin_sessions (
    id          TEXT PRIMARY KEY,               -- sha256(token)
    admin_id    INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    csrf        TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    ip          TEXT NOT NULL DEFAULT '',
    user_agent  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_admin_sessions_admin ON admin_sessions(admin_id);

CREATE TABLE api_keys (
    id           INTEGER PRIMARY KEY,
    name         TEXT NOT NULL,
    key_hash     TEXT NOT NULL UNIQUE,
    prefix       TEXT NOT NULL,
    created_by   INTEGER REFERENCES admins(id) ON DELETE SET NULL,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER
);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE groups (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    note       TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE users (
    id                INTEGER PRIMARY KEY,
    username          TEXT NOT NULL UNIQUE,
    status            TEXT NOT NULL DEFAULT 'active', -- effective: active|limited|expired|on_hold|disabled
    forced_status     TEXT NOT NULL DEFAULT '',       -- admin override: ''|disabled|limited|expired
    data_limit        INTEGER NOT NULL DEFAULT 0,     -- 0 = unlimited
    used_bytes        INTEGER NOT NULL DEFAULT 0,     -- counted against data_limit
    lifetime_bytes    INTEGER NOT NULL DEFAULT 0,     -- never reset
    expire_at         INTEGER,                        -- NULL = never
    on_hold           INTEGER NOT NULL DEFAULT 0,     -- expiry starts at first connection
    on_hold_days      INTEGER NOT NULL DEFAULT 0,     -- duration applied at first connection
    activated_at      INTEGER,
    device_limit      INTEGER NOT NULL DEFAULT 0,     -- 0 = unlimited
    speed_limit_mbps  INTEGER NOT NULL DEFAULT 0,     -- 0 = unlimited
    note              TEXT NOT NULL DEFAULT '',
    sub_token         TEXT NOT NULL UNIQUE,
    uuid              TEXT NOT NULL,
    secret            TEXT NOT NULL,                  -- sealed; trojan/ss/hy2/eap/ppp password
    wg_private_key    TEXT NOT NULL,                  -- sealed
    wg_public_key     TEXT NOT NULL,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    last_online_at    INTEGER,
    created_by        INTEGER
);
CREATE INDEX idx_users_status ON users(status);
CREATE INDEX idx_users_expire ON users(expire_at);
CREATE INDEX idx_users_lifetime ON users(lifetime_bytes);

CREATE TABLE user_groups (
    user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);
CREATE INDEX idx_user_groups_group ON user_groups(group_id);

CREATE TABLE nodes (
    id               INTEGER PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE,
    address          TEXT NOT NULL,
    agent_port       INTEGER NOT NULL DEFAULT 62050,
    usage_ratio      REAL NOT NULL DEFAULT 1.0,
    status           TEXT NOT NULL DEFAULT 'pending', -- pending|online|offline|error
    last_error       TEXT NOT NULL DEFAULT '',
    last_sync_at     INTEGER,
    last_seen_at     INTEGER,
    agent_version    TEXT NOT NULL DEFAULT '',
    xray_version     TEXT NOT NULL DEFAULT '',
    public_ip        TEXT NOT NULL DEFAULT '',
    country          TEXT NOT NULL DEFAULT '',
    country_code     TEXT NOT NULL DEFAULT '',
    provider         TEXT NOT NULL DEFAULT '',
    cert_pem         TEXT NOT NULL DEFAULT '',        -- agent certificate issued by panel CA
    desired_revision INTEGER NOT NULL DEFAULT 0,
    applied_revision INTEGER NOT NULL DEFAULT 0,
    last_usage_seq   INTEGER NOT NULL DEFAULT 0,
    usage_epoch      TEXT NOT NULL DEFAULT '',        -- agent journal identity; change resets the ledger
    health_json      TEXT NOT NULL DEFAULT '{}',
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE TABLE node_enroll_tokens (
    id         INTEGER PRIMARY KEY,
    node_id    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER,
    created_at INTEGER NOT NULL
);

CREATE TABLE node_ssh (
    node_id     INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    username    TEXT NOT NULL,
    port        INTEGER NOT NULL DEFAULT 22,
    auth_method TEXT NOT NULL,          -- password|key
    secret      TEXT NOT NULL,          -- sealed password or private key
    passphrase  TEXT NOT NULL DEFAULT '', -- sealed
    host_key    TEXT NOT NULL DEFAULT '', -- pinned on first use
    updated_at  INTEGER NOT NULL
);

CREATE TABLE cores (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    protocol   TEXT NOT NULL,           -- xray|ikev2|l2tp|pptp|hysteria2|wireguard|ipsec
    note       TEXT NOT NULL DEFAULT '',
    config     TEXT NOT NULL DEFAULT '{}', -- protocol specific, non secret
    secrets    TEXT NOT NULL DEFAULT '',   -- sealed JSON
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE core_nodes (
    core_id INTEGER NOT NULL REFERENCES cores(id) ON DELETE CASCADE,
    node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    status  TEXT NOT NULL DEFAULT 'pending',
    error   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (core_id, node_id)
);

CREATE TABLE inbounds (
    id         INTEGER PRIMARY KEY,
    core_id    INTEGER NOT NULL REFERENCES cores(id) ON DELETE CASCADE,
    tag        TEXT NOT NULL UNIQUE,
    protocol   TEXT NOT NULL,           -- vless|vmess|trojan|shadowsocks
    transport  TEXT NOT NULL DEFAULT 'tcp', -- tcp|ws|grpc
    security   TEXT NOT NULL DEFAULT 'none', -- none|tls|reality
    port       INTEGER NOT NULL,
    config     TEXT NOT NULL DEFAULT '{}',
    secrets    TEXT NOT NULL DEFAULT '',   -- sealed (reality private key, ss server key)
    created_at INTEGER NOT NULL
);

CREATE TABLE xray_outbounds (
    id         INTEGER PRIMARY KEY,
    core_id    INTEGER NOT NULL REFERENCES cores(id) ON DELETE CASCADE,
    tag        TEXT NOT NULL,
    kind       TEXT NOT NULL,           -- link|wireguard|warp
    source     TEXT NOT NULL DEFAULT '', -- sealed original link / interface text
    config     TEXT NOT NULL DEFAULT '{}', -- sealed xray outbound JSON
    note       TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    UNIQUE (core_id, tag)
);

CREATE TABLE hosts (
    id                INTEGER PRIMARY KEY,
    remark            TEXT NOT NULL,
    address           TEXT NOT NULL,
    protocol          TEXT NOT NULL,
    core_id           INTEGER NOT NULL REFERENCES cores(id) ON DELETE CASCADE,
    inbound_id        INTEGER REFERENCES inbounds(id) ON DELETE CASCADE,
    node_id           INTEGER REFERENCES nodes(id) ON DELETE CASCADE,
    port              INTEGER,
    sni               TEXT NOT NULL DEFAULT '',
    alpn              TEXT NOT NULL DEFAULT '',
    fingerprint       TEXT NOT NULL DEFAULT '',
    path              TEXT NOT NULL DEFAULT '',
    host_header       TEXT NOT NULL DEFAULT '',
    security          TEXT NOT NULL DEFAULT '',  -- '' inherit|none|tls|reality
    allow_insecure    INTEGER NOT NULL DEFAULT 0,
    fragment_enabled  INTEGER NOT NULL DEFAULT 0,
    fragment_length   TEXT NOT NULL DEFAULT '40-60',
    fragment_interval TEXT NOT NULL DEFAULT '10-20',
    fragment_packets  TEXT NOT NULL DEFAULT 'tlshello',
    sort              INTEGER NOT NULL DEFAULT 0,
    last_ping_ms      INTEGER,
    ping_at           INTEGER,
    created_at        INTEGER NOT NULL
);
CREATE INDEX idx_hosts_core ON hosts(core_id);

CREATE TABLE group_hosts (
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    host_id  INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, host_id)
);
CREATE INDEX idx_group_hosts_host ON group_hosts(host_id);

-- Idempotency ledger: every usage batch from an agent is applied exactly once.
CREATE TABLE usage_batches (
    node_id     INTEGER NOT NULL,
    seq         INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    bytes       INTEGER NOT NULL,
    PRIMARY KEY (node_id, seq)
);

CREATE TABLE usage_daily (
    day      TEXT NOT NULL,             -- YYYY-MM-DD (server local)
    node_id  INTEGER NOT NULL,
    user_id  INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    up       INTEGER NOT NULL DEFAULT 0,
    down     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, node_id, user_id, protocol)
);
CREATE INDEX idx_usage_daily_user ON usage_daily(user_id);

CREATE TABLE node_usage_daily (
    day     TEXT NOT NULL,
    node_id INTEGER NOT NULL,
    up      INTEGER NOT NULL DEFAULT 0,
    down    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, node_id)
);

-- Live data-plane sessions reported by agents (device-limit enforcement).
CREATE TABLE conn_sessions (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    node_id    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    protocol   TEXT NOT NULL,
    device_key TEXT NOT NULL,           -- protocol specific (source ip, peer key, ppp iface ...)
    remote_ip  TEXT NOT NULL DEFAULT '',
    started_at INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    ended_at   INTEGER,
    rejected   INTEGER NOT NULL DEFAULT 0,
    UNIQUE (node_id, protocol, user_id, device_key, started_at)
);
CREATE INDEX idx_conn_sessions_active ON conn_sessions(user_id, ended_at);
CREATE INDEX idx_conn_sessions_started ON conn_sessions(started_at);

-- Devices that opened the subscription URL.
CREATE TABLE sub_devices (
    id          INTEGER PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    hwid        TEXT NOT NULL DEFAULT '',
    client      TEXT NOT NULL DEFAULT '',
    platform    TEXT NOT NULL DEFAULT '',
    user_agent  TEXT NOT NULL DEFAULT '',
    ip          TEXT NOT NULL DEFAULT '',
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    fetches     INTEGER NOT NULL DEFAULT 1,
    UNIQUE (user_id, fingerprint)
);

-- Subscription fetch / client connection report log.
CREATE TABLE sub_access_log (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    at         INTEGER NOT NULL,
    ip         TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    client     TEXT NOT NULL DEFAULT '',
    platform   TEXT NOT NULL DEFAULT '',
    result     TEXT NOT NULL DEFAULT 'ok'  -- ok|device_limit|disabled
);
CREATE INDEX idx_sub_access_user ON sub_access_log(user_id, at);

CREATE TABLE audit_log (
    id       INTEGER PRIMARY KEY,
    at       INTEGER NOT NULL,
    actor    TEXT NOT NULL,
    action   TEXT NOT NULL,
    target   TEXT NOT NULL DEFAULT '',
    detail   TEXT NOT NULL DEFAULT '',
    ip       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_audit_at ON audit_log(at);
