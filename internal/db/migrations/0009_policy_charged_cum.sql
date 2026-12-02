-- v1.0.2: per node and user, the node's cumulative counter (journal epoch)
-- up to the last batch this database charged, written in the same
-- transaction as the batches (-1 = unknown). A panel restored from an older
-- backup charges exactly the bytes collected after it (store.ReconcileUsageGap).
ALTER TABLE node_user_policy ADD COLUMN charged_cum INTEGER NOT NULL DEFAULT -1;
