-- v1.2.0: every IP independent (main IP included), one core per IP,
-- PPTP removed (docs/ip-pool.md §10, docs/v1.2.0-status.md).
-- Runs once, in one transaction (internal/db).

-- 1. A user may own several dedicated IPs, also on one node (v1.0.1–v1.1.0:
--    one per node, unique index).
DROP INDEX IF EXISTS idx_node_ips_owner;
CREATE INDEX idx_node_ips_owner ON node_ips(owner_user_id) WHERE owner_user_id IS NOT NULL;

-- 2. Egress model per node. 0 = v1.2.0: a session leaves from the IP it
--    connected to. 1 = the v1.0.1–v1.1.0 model kept for nodes that already
--    had dedicated owners: an owner leaves from its own IP on every core of
--    the node (switchable in the panel; nothing changes for existing users
--    by the upgrade).
ALTER TABLE nodes ADD COLUMN owner_egress INTEGER NOT NULL DEFAULT 0;
UPDATE nodes SET owner_egress = 1
WHERE id IN (SELECT node_id FROM node_ips WHERE owner_user_id IS NOT NULL AND access = 'dedicated');

-- 3. PPTP removed (insecure): its cores and hosts leave the configuration;
--    usage history (usage rows with protocol 'pptp') is kept.
INSERT INTO audit_log(at, actor, action, target, detail)
SELECT CAST(strftime('%s','now') AS INTEGER), 'system', 'migration_pptp_removed', 'cores',
       'PPTP removed in v1.2.0: ' || COUNT(*) || ' core(s): ' || GROUP_CONCAT(name, ', ') ||
       '; hosts: ' || (SELECT COUNT(*) FROM hosts WHERE protocol = 'pptp' OR core_id IN (SELECT id FROM cores WHERE protocol = 'pptp'))
FROM cores WHERE protocol = 'pptp'
HAVING COUNT(*) > 0;
UPDATE nodes SET desired_revision = desired_revision + 1
WHERE id IN (SELECT node_id FROM core_nodes WHERE core_id IN (SELECT id FROM cores WHERE protocol = 'pptp'));
DELETE FROM hosts WHERE protocol = 'pptp' OR core_id IN (SELECT id FROM cores WHERE protocol = 'pptp');
DELETE FROM core_nodes WHERE core_id IN (SELECT id FROM cores WHERE protocol = 'pptp');
DELETE FROM cores WHERE protocol = 'pptp';

-- 4. Shared IPsec cores (IKEv2, XAuth, L2TP) of v1.0.1–v1.1.0: one core per
--    node answered on every pool IP, with one host per pool IP. Each
--    (core, node, pool IP) with hosts becomes its own core bound to that IP:
--    same configuration and credentials (sealed blob copied, same master
--    key), same port and server identity (existing client profiles keep
--    working), the hosts move to it with their ids, groups and settings.
CREATE TEMP TABLE v120_split AS
SELECT DISTINCT c.id AS old_core, i.node_id AS node_id, i.id AS ip_id,
       c.name || ' · ' || CASE WHEN i.domain <> '' THEN i.domain ELSE i.public_ip END AS new_name
FROM hosts h
JOIN cores c ON c.id = h.core_id
JOIN node_ips i ON i.id = h.ip_id
JOIN core_nodes cn ON cn.core_id = c.id AND cn.node_id = i.node_id AND cn.ip_id IS NULL
WHERE c.protocol IN ('ikev2', 'ipsec', 'l2tp') AND i.kind <> 'primary';

UPDATE v120_split SET new_name = new_name || ' #' || ip_id
WHERE new_name IN (SELECT name FROM cores)
   OR (SELECT COUNT(*) FROM v120_split s2 WHERE s2.new_name = v120_split.new_name) > 1;

-- auto_key: the key the v1.2.0 IP wizard uses for this IP and protocol, so
-- a later wizard run on the IP finds the core instead of a duplicate
INSERT INTO cores(name, protocol, note, config, secrets, created_at, updated_at, auto_key)
SELECT s.new_name, c.protocol, 'v1.2.0: split from «' || c.name || '» (one core per IP)', c.config, c.secrets,
       CAST(strftime('%s','now') AS INTEGER), CAST(strftime('%s','now') AS INTEGER),
       CASE WHEN EXISTS (SELECT 1 FROM cores x WHERE x.auto_key = 'ip' || s.ip_id || ':' || c.protocol) THEN NULL
            ELSE 'ip' || s.ip_id || ':' || c.protocol END
FROM v120_split s JOIN cores c ON c.id = s.old_core;

INSERT INTO core_nodes(core_id, node_id, status, error, ip_id)
SELECT n.id, s.node_id, 'pending', '', s.ip_id
FROM v120_split s JOIN cores n ON n.name = s.new_name;

UPDATE hosts SET
    core_id = (SELECT n.id FROM v120_split s JOIN cores n ON n.name = s.new_name
               WHERE s.old_core = hosts.core_id AND s.ip_id = hosts.ip_id),
    auto_key = CASE WHEN auto_key IS NULL THEN NULL ELSE
               'c' || (SELECT n.id FROM v120_split s JOIN cores n ON n.name = s.new_name
                       WHERE s.old_core = hosts.core_id AND s.ip_id = hosts.ip_id)
               || ':n' || (SELECT node_id FROM node_ips WHERE id = hosts.ip_id) || ':i0:ip' || hosts.ip_id END
WHERE EXISTS (SELECT 1 FROM v120_split s WHERE s.old_core = hosts.core_id AND s.ip_id = hosts.ip_id);

INSERT INTO audit_log(at, actor, action, target, detail)
SELECT CAST(strftime('%s','now') AS INTEGER), 'system', 'migration_ip_cores', 'cores',
       'v1.2.0: shared IPsec cores split into ' || COUNT(*) || ' per-IP core(s): ' || GROUP_CONCAT(new_name, ', ')
FROM v120_split HAVING COUNT(*) > 0;

UPDATE nodes SET desired_revision = desired_revision + 1 WHERE id IN (SELECT node_id FROM v120_split);
DROP TABLE v120_split;
