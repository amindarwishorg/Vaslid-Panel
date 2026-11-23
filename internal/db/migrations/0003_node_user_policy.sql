-- Per node and user: the node's reported counters and the policy the panel
-- has confirmed on that node (byte-lease ceiling, shared speed share).
CREATE TABLE node_user_policy (
    node_id    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    epoch      TEXT    NOT NULL DEFAULT '',
    cum        INTEGER NOT NULL DEFAULT 0,  -- raw bytes in the node's journal epoch
    rate       INTEGER NOT NULL DEFAULT 0,  -- bytes/s, last collection
    held       INTEGER NOT NULL DEFAULT 0,
    byte_limit INTEGER NOT NULL DEFAULT -1, -- confirmed ceiling (-1 = none)
    speed      INTEGER NOT NULL DEFAULT 0,  -- confirmed shared speed share (0 = none)
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, user_id)
);
CREATE INDEX idx_node_user_policy_user ON node_user_policy(user_id);
