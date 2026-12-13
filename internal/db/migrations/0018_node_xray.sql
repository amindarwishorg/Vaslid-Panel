-- v1.6.0: Xray version manager. Per node: automatic Xray updates (off by
-- default, also for every node that existed before this version) and the
-- result of the last automatic run. The version a node runs is the agent's
-- state (GET /v1/xray), never overwritten by panel or node updates.
CREATE TABLE node_xray (
  node_id INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  auto_update INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0,
  last_auto_at INTEGER NOT NULL DEFAULT 0,
  last_auto_result TEXT NOT NULL DEFAULT ''
);
