# Progress log

## Session 1 (2026-11-22)

Done and pushed (branch `claude/affectionate-hamilton-u6wtld`):

1. Core: SQLite schema + migrations, sealed secrets (AES-256-GCM master key),
   Argon2id passwords, RFC 6238 TOTP, RBAC, Jalali calendar, repositories.
2. Shared accounting: per (node, seq, epoch) exactly-once usage batches, usage
   ratio per node, on-hold activation at first use, statuses, device registry.
3. Protocol plugins: Xray inbounds (VLESS/VMess/Trojan/Shadowsocks over
   TCP/WS/gRPC with TLS/REALITY), WireGuard, Hysteria2, IKEv2 (cert/PSK +
   EAP), IPsec XAuth, L2TP/IPsec, PPTP; desired-state renderer; links,
   WireGuard conf, mobileconfig, sswan, Xray JSON with TLS fragment, sub page.
4. Agent: mTLS API, runtimes for all daemons, NAT + tc shaper, durable journal.
5. Panel: REST API, node manager (5 s polling, cut-off, device limit), SSH
   jobs with live output, backup/restore/migration, Let's Encrypt, setup.
6. Tests: unit + integration (real agent over mTLS) + real Xray e2e
   (7 inbound variants through real tunnels, stats, quota cut-off).

In progress: web UI (Vue 3), installer scripts, CI/release workflows, docs.
