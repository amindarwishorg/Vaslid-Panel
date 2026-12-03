-- v1.1.0: IP access model, IP sync, automatic cores (docs/ip-pool.md §6).
--
-- Every pool IP gets an access mode, independent of its operational status:
--   dedicated  one user (owner_user_id), exactly the v1.0.1/v1.0.2 model;
--   selected   a set of users (node_ip_users) share the address;
--   public     every eligible user may use the address.
-- Existing IPs keep their meaning: they are all 'dedicated' (an available
-- IP has no owner and serves nobody, as before). Runs once, in one
-- transaction (internal/db).

ALTER TABLE node_ips ADD COLUMN access TEXT NOT NULL DEFAULT 'dedicated';

-- users of a 'selected' IP; a deleted user leaves every set
CREATE TABLE node_ip_users (
    ip_id    INTEGER NOT NULL REFERENCES node_ips(id) ON DELETE CASCADE,
    user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    added_at INTEGER NOT NULL,
    PRIMARY KEY (ip_id, user_id)
);
CREATE INDEX idx_node_ip_users_user ON node_ip_users(user_id);

-- IP sync: where the row came from, the interface, when the node last
-- reported the address and since when it is missing (history is kept)
ALTER TABLE node_ips ADD COLUMN source TEXT NOT NULL DEFAULT 'manual'; -- manual|sync
ALTER TABLE node_ips ADD COLUMN iface TEXT NOT NULL DEFAULT '';
ALTER TABLE node_ips ADD COLUMN last_seen_at INTEGER;
ALTER TABLE node_ips ADD COLUMN missing_since INTEGER;
ALTER TABLE nodes ADD COLUMN ip_synced_at INTEGER;
ALTER TABLE nodes ADD COLUMN ip_sync_error TEXT NOT NULL DEFAULT '';

-- AWS addresses registered before v1.1.0 are Elastic IPs (kind 'elastic'
-- is new; the data plane treats every non-main kind the same way)
UPDATE node_ips SET kind = 'elastic' WHERE provider = 'aws' AND kind = 'secondary' AND public_ip <> local_ip;

-- automatic cores (IP wizard): one core per (IP, protocol variant); the key
-- makes a repeated run find the core it created instead of a duplicate
ALTER TABLE cores ADD COLUMN auto_key TEXT;
CREATE UNIQUE INDEX idx_cores_auto_key ON cores(auto_key) WHERE auto_key IS NOT NULL;
