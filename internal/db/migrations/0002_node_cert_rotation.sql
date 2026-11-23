-- Node certificate rotation: the next certificate is pinned alongside the
-- current one until the agent serves it (see nodes.Manager.RotateCert).
ALTER TABLE nodes ADD COLUMN next_cert_pem TEXT NOT NULL DEFAULT '';
