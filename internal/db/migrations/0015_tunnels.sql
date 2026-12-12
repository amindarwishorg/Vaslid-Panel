-- v1.4.0: relay tunnels (docs/tunnel.md).
--
-- A node is an exit node (every existing node) or a relay. A tunnel joins a
-- relay to ONE exit IP of a pool (node_ips row, the main IP included) and
-- forwards that IP's cores through an encrypted tunnel; the users' internet
-- traffic still leaves from the exit IP. Nothing changes for existing data:
-- no tunnel exists after the upgrade, every node stays an exit node and
-- every IP stays direct. Additive only (an older panel restored from its
-- own pre-update backup never sees these tables).
ALTER TABLE nodes ADD COLUMN role TEXT NOT NULL DEFAULT 'exit'; -- exit | relay

CREATE TABLE tunnels (
    id              INTEGER PRIMARY KEY,
    name            TEXT NOT NULL,
    relay_node_id   INTEGER NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    exit_node_id    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    exit_ip_id      INTEGER NOT NULL REFERENCES node_ips(id) ON DELETE RESTRICT,
    engine          TEXT NOT NULL DEFAULT 'wireguard',  -- wireguard | ipsec
    ingress_ip      TEXT NOT NULL DEFAULT '',           -- relay address clients dial ('' = relay's address)
    ingress_domain  TEXT NOT NULL DEFAULT '',           -- name clients dial ('' = ingress IP)
    mode            TEXT NOT NULL DEFAULT 'strict',     -- strict | fallback
    scope           TEXT NOT NULL DEFAULT 'all',        -- all | selected (tunnel_cores)
    enabled         INTEGER NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'disabled',
    status_error    TEXT NOT NULL DEFAULT '',
    slot            INTEGER NOT NULL UNIQUE,            -- interface vt<slot>, routing table, mark
    port            INTEGER NOT NULL,                   -- underlay UDP port (WireGuard)
    keys            TEXT NOT NULL DEFAULT '',           -- sealed JSON
    key_rotated_at  INTEGER,
    config_version  INTEGER NOT NULL DEFAULT 1,
    health          TEXT NOT NULL DEFAULT '{}',
    checked_at      INTEGER,
    activated_at    INTEGER,                            -- first healthy check since enabled
    healthy_at      INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);
-- one tunnel per exit IP: an IP's endpoint is never ambiguous
CREATE UNIQUE INDEX idx_tunnels_exit_ip ON tunnels(exit_ip_id);
CREATE INDEX idx_tunnels_relay ON tunnels(relay_node_id);

-- scope 'selected': the cores of the exit IP the tunnel carries
CREATE TABLE tunnel_cores (
    tunnel_id INTEGER NOT NULL REFERENCES tunnels(id) ON DELETE CASCADE,
    core_id   INTEGER NOT NULL REFERENCES cores(id) ON DELETE CASCADE,
    PRIMARY KEY (tunnel_id, core_id)
);

-- port assignments on the relay; the unique index refuses two tunnels on
-- one ingress address and port (they could not be told apart)
CREATE TABLE tunnel_ports (
    tunnel_id     INTEGER NOT NULL REFERENCES tunnels(id) ON DELETE CASCADE,
    relay_node_id INTEGER NOT NULL,
    ingress_ip    TEXT NOT NULL,
    proto         TEXT NOT NULL,       -- tcp | udp
    ingress_port  INTEGER NOT NULL,
    exit_port     INTEGER NOT NULL,
    kind          TEXT NOT NULL,       -- protocol family (xray, hysteria2, wireguard, ipsec)
    PRIMARY KEY (tunnel_id, proto, exit_port)
);
CREATE UNIQUE INDEX idx_tunnel_ports_ingress ON tunnel_ports(relay_node_id, ingress_ip, proto, ingress_port);

-- benchmark results (relay, exit IP, per engine)
CREATE TABLE tunnel_benchmarks (
    id            INTEGER PRIMARY KEY,
    relay_node_id INTEGER NOT NULL,
    exit_ip_id    INTEGER NOT NULL,
    results       TEXT NOT NULL,   -- JSON [TunnelBenchResult]
    recommended   TEXT NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL
);

-- what happened to a tunnel (status changes, key rotations, admin actions)
CREATE TABLE tunnel_events (
    id        INTEGER PRIMARY KEY,
    tunnel_id INTEGER NOT NULL,
    at        INTEGER NOT NULL,
    kind      TEXT NOT NULL,
    detail    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_tunnel_events_tunnel ON tunnel_events(tunnel_id, at);
