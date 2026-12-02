-- v1.0.1: explicit host access, automatic hosts, IP pool (dedicated user IPs).
--
-- Host access (docs/ip-pool.md, "Host access"):
--   public = 1                  -> every eligible user (Public)
--   public = 0 and >= 1 group   -> members of those groups only (Assigned)
--   public = 0 and no group     -> nobody (Ungrouped, the default of new hosts)
-- v1.0.0 treated a host without a group as public. To keep every existing
-- user's access exactly as it was, those hosts become explicitly Public here
-- (and the count is written to the audit log). Hosts with groups keep them.
-- Runs once, in one transaction, like every migration (internal/db).

ALTER TABLE hosts ADD COLUMN public INTEGER NOT NULL DEFAULT 0;
-- automatic hosts: origin 'auto', auto_key identifies the (core, node,
-- inbound, ip) the host was generated for; customized = the admin edited it,
-- so later syncs never overwrite it; disabled = admin switched it off.
ALTER TABLE hosts ADD COLUMN origin TEXT NOT NULL DEFAULT 'manual';
ALTER TABLE hosts ADD COLUMN auto_key TEXT;
ALTER TABLE hosts ADD COLUMN customized INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
-- dedicated IP the host belongs to (only its owner may use it)
ALTER TABLE hosts ADD COLUMN ip_id INTEGER;
CREATE UNIQUE INDEX idx_hosts_auto_key ON hosts(auto_key) WHERE auto_key IS NOT NULL;
CREATE INDEX idx_hosts_ip ON hosts(ip_id);

INSERT INTO audit_log(at, actor, action, target, detail)
SELECT CAST(strftime('%s','now') AS INTEGER), 'system', 'migration_hosts_public', 'hosts',
       'v1.0.0 hosts without a group made explicitly Public: ' || COUNT(*)
FROM hosts WHERE NOT EXISTS (SELECT 1 FROM group_hosts g WHERE g.host_id = hosts.id)
HAVING COUNT(*) > 0;

UPDATE hosts SET public = 1
WHERE NOT EXISTS (SELECT 1 FROM group_hosts g WHERE g.host_id = hosts.id);

-- IP pool: public addresses of a node and the local address each maps to.
CREATE TABLE node_ips (
    id             INTEGER PRIMARY KEY,
    node_id        INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    public_ip      TEXT NOT NULL UNIQUE,
    local_ip       TEXT NOT NULL,
    provider       TEXT NOT NULL DEFAULT 'manual',   -- manual|aws|hetzner|other
    kind           TEXT NOT NULL DEFAULT 'secondary',-- primary|secondary|floating|routed
    region         TEXT NOT NULL DEFAULT '',
    domain         TEXT NOT NULL DEFAULT '',
    -- available|reserved|assigned|provisioning|releasing|error|disabled
    status         TEXT NOT NULL DEFAULT 'available',
    owner_user_id  INTEGER,                          -- current owner (assigned)
    -- releasing: the previous owner and the node revision that removes it;
    -- the IP becomes available once the node has applied that revision
    release_user_id INTEGER,
    release_rev    INTEGER NOT NULL DEFAULT 0,
    note           TEXT NOT NULL DEFAULT '',
    aws_allocation_id  TEXT NOT NULL DEFAULT '',
    aws_association_id TEXT NOT NULL DEFAULT '',
    aws_instance_id    TEXT NOT NULL DEFAULT '',
    aws_eni_id         TEXT NOT NULL DEFAULT '',
    -- reported by the node: is local_ip configured, observed egress address
    os_state       TEXT NOT NULL DEFAULT 'unknown',  -- unknown|ok|missing
    observed_egress TEXT NOT NULL DEFAULT '',
    checked_at     INTEGER,
    last_error     TEXT NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    UNIQUE (node_id, local_ip)
);
-- one owner per IP is the column itself; one dedicated IP per user per node
CREATE UNIQUE INDEX idx_node_ips_owner ON node_ips(node_id, owner_user_id) WHERE owner_user_id IS NOT NULL;
CREATE INDEX idx_node_ips_node ON node_ips(node_id);

CREATE TABLE ip_events (
    id      INTEGER PRIMARY KEY,
    ip_id   INTEGER NOT NULL,
    node_id INTEGER NOT NULL,
    at      INTEGER NOT NULL,
    actor   TEXT NOT NULL,
    action  TEXT NOT NULL,
    detail  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_ip_events_ip ON ip_events(ip_id, at);

-- a core on a node may be bound to one dedicated IP: it listens on that
-- IP's local address and only the IP's owner is authorized on it
ALTER TABLE core_nodes ADD COLUMN ip_id INTEGER;
