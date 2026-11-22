# Vaslid Panel · پنل وصلید

Multi-node VPN management panel: **Xray (VLESS / VMess / Trojan / Shadowsocks), IKEv2, L2TP/IPsec, PPTP, WireGuard, Hysteria2, IPsec (XAuth)**,
with **one shared traffic quota across every node and protocol**, cross-protocol device limits, per-user speed limits,
Persian-first (RTL) responsive admin UI with Jalali calendar, subscription page, and one-command installers for Ubuntu Server 24.04.

> **Status: alpha — not production-ready.** Unit, integration and real-Xray end-to-end tests pass; validation on real
> Ubuntu 24.04 servers with ≥ 2 nodes is still pending. See [docs/release-readiness.md](docs/release-readiness.md) and
> [docs/known-gaps.md](docs/known-gaps.md).

## Features
- **Dashboard**: users, active users, today's traffic, connected nodes, CPU/RAM/disk, live traffic, uptime (5 s refresh),
  traffic chart per node (1/7/14/30 days), node list with IP country/provider, status breakdown, 24 h connections per protocol.
- **Users**: single and bulk creation, status tabs, search by group, bulk status/delete, pagination (default 20),
  top-100 consumers, expiring soon, user popup with links (all protocols, QR, profiles, app connection report),
  devices (delete one/all), edit, reset links, disable, delete; "start expiry at first connection".
- **Hosts** with dynamic display names, per-host overrides (port, SNI, ALPN, fingerprint, path, Host, security, allowInsecure)
  and TLS ClientHello fragmentation.
- **Groups**: hosts in no group are public; assigned hosts are visible only to members.
- **Nodes**: one-line install with one-time token, SSH auto install/update/terminal with live output, 5 s health checks, traffic stats.
- **Cores**: unlimited cores per protocol, activation per node with instant apply; Xray inbound builder (REALITY key generation),
  outbounds (share links, WireGuard config, WARP), routing, JSON import.
- **Settings**: password, TOTP 2FA, admins with permissions, panel/subscription addresses, Let's Encrypt, API keys,
  backup/restore, migration to another server over SSH, restart.

## Install (from a GitHub release)
Each release's notes contain four checksum-pinned commands: **install panel**, **install node** (also generated inside the
panel with a one-time token), **update panel**, **update node**. Run them as root on Ubuntu Server 24.04.

## Develop
```bash
make web      # build the Vue UI into internal/webui/dist
make test     # go vet + go test -race ./...
make e2e      # real Xray tunnels (builds Xray v26.3.27 from source)
make build    # bin/vaslid-panel, bin/vaslid-agent
```
Docs: [architecture](docs/architecture.md) · [engineering decisions](docs/engineering-decisions.md) ·
[requirements traceability](docs/requirements/traceability.md) · [test evidence](docs/test-evidence.md) ·
[راهنمای مدیر (فارسی)](docs/admin-guide-fa.md) · [plugin guide](docs/plugin-development.md) ·
[progress](docs/progress.md) · [next actions](docs/next-actions.md).

## Security
Secrets (PSKs, private keys, SSH credentials, TOTP seeds) are encrypted at rest; panel ⇄ node traffic uses mutual TLS
with a private CA; CSRF/Origin checks, strict cookies, CSP, login rate limiting, RBAC and an audit log protect the panel.
Report vulnerabilities privately to the repository owner.
