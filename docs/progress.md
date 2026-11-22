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
6. Web UI (Vue 3): every page in the spec, fa/en, RTL/LTR, Jalali, mobile.
7. Installers/updaters (pinned), node systemd units, Makefile, CI + release workflows.
8. Docs: traceability (≈130 atomic requirements), architecture, decisions,
   evidence, gaps, readiness, admin guide (fa), plugin guide.

Tests: 48 Go tests (race) + real Xray e2e + 4 web tests + Playwright smoke
(desktop + iPhone) — all passing. See docs/test-evidence.md.

CI on GitHub Actions: green (https://github.com/amindarwishorg/Vaslid-Panel/actions/runs/45046297861).
PR: https://github.com/amindarwishorg/Vaslid-Panel/pull/1 (draft).
Blocked: real Ubuntu 24.04 panel +
≥ 2 nodes validation not possible in this container (no systemd/kernel).
