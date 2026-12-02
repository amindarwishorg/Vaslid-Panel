-- v1.0.2: when the user last had traffic on a node (byte leases weight the
-- nodes a user used recently; a "held" report alone is not activity).
ALTER TABLE node_user_policy ADD COLUMN active_at INTEGER NOT NULL DEFAULT 0;
