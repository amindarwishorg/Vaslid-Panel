-- v1.5.0: external devices. An admin can give one client outside the app
-- (V2Box, v2rayN, strongSwan, …) its own subscription link: a row in
-- app_devices with kind='external', no device key (it can never use the
-- app API) and its own VPN credentials (0016), so the nodes count it as one
-- device whatever its address (contract.DeviceKeyOf) and revoking it removes
-- only its credentials. The token is the identity (no client-reported id).
ALTER TABLE app_devices ADD COLUMN kind TEXT NOT NULL DEFAULT 'app';
ALTER TABLE app_devices ADD COLUMN sub_token TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX idx_app_devices_sub_token ON app_devices(sub_token) WHERE sub_token != '';
