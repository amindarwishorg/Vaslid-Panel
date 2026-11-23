# Real-server test harness

Scripts used for the real-server sessions recorded in
`docs/test-evidence.md`. They are environment-specific (addresses of the
test servers at the time, test user ids, host ids) and are kept so every
result can be reproduced; adapt the variables at the top before reuse.

- `client/` — run on a test client machine (sessions 6+): link smoke test
  through every Xray/Hysteria2/WireGuard host (`smoke.sh`), IKEv2 / IPsec
  XAuth / L2TP / PPTP with accounting (`ppp_ipsec.sh`), quota cut-off
  (`quota.sh`), usage growth during a long download (`growth.sh`), device
  limit (`device.sh`), speed limit (`speed.sh`, `hyspeed.sh`), SS-2022
  server-key check (`ss_check.sh`), Playwright SSH install/update through the
  panel UI (`ssh_install.js`, `ssh_update.js`), usage snapshot (`usage.py`).
- `panel-host/` — earlier sessions (2–4), run on the panel host as client.

Rules: secrets (subscription URLs, passwords, private keys) are read from
root-only files created during the test and deleted afterwards — never put
them in these scripts. Test tunnels never use the management SSH path
(network namespaces or /32 routes to a test endpoint).
