-- User ids are never reused (like node ids): SQLite hands the highest
-- deleted id to the next user, and a node that was offline during the delete
-- still holds usage batches for that id, which were then charged to the new
-- user. The counter starts above every id seen anywhere.
INSERT INTO settings(key, value)
SELECT 'next_user_id', CAST(MAX(
    COALESCE((SELECT MAX(id) FROM users), 0),
    COALESCE((SELECT MAX(user_id) FROM usage_daily), 0),
    COALESCE((SELECT MAX(user_id) FROM conn_sessions), 0),
    COALESCE((SELECT MAX(user_id) FROM node_user_policy), 0),
    COALESCE((SELECT MAX(user_id) FROM user_groups), 0)
) + 1 AS TEXT)
WHERE NOT EXISTS (SELECT 1 FROM settings WHERE key = 'next_user_id');
