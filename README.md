# Vaslid Panel · پنل وصلید

[![CI](https://github.com/amindarwishorg/Vaslid-Panel/actions/workflows/ci.yml/badge.svg)](https://github.com/amindarwishorg/Vaslid-Panel/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/amindarwishorg/Vaslid-Panel?include_prereleases&label=release)](https://github.com/amindarwishorg/Vaslid-Panel/releases)

Multi-node VPN management panel for Ubuntu Server 24.04:
**Xray (VLESS · VMess · Trojan · Shadowsocks · REALITY), Hysteria2, WireGuard,
IKEv2, IPsec (XAuth), L2TP/IPsec and PPTP** on any number of nodes, with **one
shared traffic quota across every node and protocol**, cross-node device
limits, per-user speed limits (per node or shared), a Persian-first (RTL)
responsive admin UI with Jalali dates, subscription pages and checksum-pinned
one-command installers.

> **Status: v1.0.2 — stable** (upgrading, rollback, migration: [docs/upgrade-1.0.2.md](docs/upgrade-1.0.2.md)). Supported platform: **Ubuntu 24.04** (amd64,
> arm64) for panel and nodes. Validated on real servers: one-command panel
> install, node install by command and from the panel over SSH, all 7
> protocol families with real traffic, shared quota/device/speed limits
> across nodes, fail-closed enforcement (also with a full disk), revocation,
> 5000-user load, backup/restore, updates and forced rollbacks
> (see [release readiness](docs/release-readiness.md) and
> [known gaps](docs/known-gaps.md)).

<p align="center">
  <img src="docs/screenshots/dashboard.png" width="49%" alt="Dashboard">
  <img src="docs/screenshots/nodes.png" width="49%" alt="Node detail">
  <img src="docs/screenshots/users.png" width="49%" alt="Users">
  <img src="docs/screenshots/hosts.png" width="49%" alt="Hosts">
</p>
<p align="center">
  <img src="docs/screenshots/dashboard-mobile.png" width="24%" alt="Dashboard on a phone">
  <img src="docs/screenshots/users-mobile.png" width="24%" alt="Users on a phone">
  <img src="docs/screenshots/cores.png" width="49%" alt="Cores">
</p>

## Features
- **Protocols**: unlimited cores per protocol, activated per node with one
  click. Xray inbound builder (REALITY keys, TLS with automatic Let's Encrypt
  per node, WS/gRPC/TCP), outbounds (share links, WireGuard, WARP), routing,
  JSON import. Hysteria2 with a valid certificate per node (works in V2Box) or
  a pinned self-signed one. IKEv2 profiles for iOS/macOS (`.mobileconfig`) and
  Android (`.sswan`). PPTP only for legacy devices, with a warning.
- **Users**: single and bulk creation, groups, data limit, expiry (Jalali),
  "start expiry at first connection", device limit, speed limit, link reset,
  devices, online sessions, connection report, top consumers, expiring soon.
- **Shared accounting**: every protocol on every node charges the same quota
  (with a per-node usage ratio); crossing it cuts the user off on all nodes
  within seconds. Usage ingest is exactly-once (journal with sequence/epoch).
- **Limits across nodes**: device limit counts devices on all nodes and
  protocols; speed limit applies per node or as one shared total.
- **Hosts & groups**: hosts are created automatically when a core is
  activated on a node; each host is **Public** (every eligible user),
  **assigned to groups** (members only) or **Ungrouped** (nobody — the default
  of new hosts). Dynamic display names (`{USERNAME}`, `{DAYS_LEFT}`...),
  per-host overrides, and *Check connection* (DNS, Cloudflare proxy, real
  TLS handshake and certificate).
- **Dedicated user IPs (IP Pool)**: a node can have several public IPs (e.g.
  AWS Elastic IPs); each IP belongs to one user, whose traffic on every
  protocol leaves from it and nobody else's does — enforced on the node,
  fail-closed ([docs/ip-pool.md](docs/ip-pool.md)).
- **Nodes**: one-line install with a one-time token, or install/update/terminal
  over SSH from the panel with host-key fingerprint verification and live
  output; 5 s health checks; per-service status; traffic charts.
- **Panel**: dashboard (users, traffic, CPU/RAM/disk, live rate, uptime),
  admins with permissions, TOTP 2FA, API keys, audit log, backup/restore,
  migration to another server, Persian/English UI, mobile layout.

## Architecture
```
 admins (browser) ──HTTPS──▶ vaslid-panel (Go, single binary, SQLite, embedded Vue UI)
 VPN apps ─────HTTPS /sub──▶     │  REST API · node manager · renderer · subscriptions
                                 │ mutual TLS (private CA), JSON contract, desired state
            ┌────────────────────┼─────────────────────┐
            ▼                    ▼                     ▼
      vaslid-agent         vaslid-agent          vaslid-agent      (Ubuntu 24.04 nodes)
      Xray · Hysteria2 · WireGuard · strongSwan (IKEv2/XAuth/L2TP) · xl2tpd · pptpd
      netfilter/tc shaping · usage journal · agent port open to the panel only
```
Details: [architecture](docs/architecture.md) · [developer guide](docs/developer-guide.md) ·
[HTTP API](docs/api.md) · [engineering decisions](docs/engineering-decisions.md).

## Install
Every [release](https://github.com/amindarwishorg/Vaslid-Panel/releases) lists
four commands. Each one downloads its installer from that release, checks the
sha256 written into the command itself and only then runs it; the installer
checks the sha256 of the bundle it downloads too. Run them as root on Ubuntu
Server 24.04.

| Step | Command (from the release notes) | What it does |
|---|---|---|
| 1. Panel | *Install the panel* | Asks for the panel domain (or `--domain`), checks DNS and ports 80/443, installs the panel, database and service, obtains a Let's Encrypt certificate, and prints the login URL (secret path), username `admin` and a generated password **on the terminal only**. Re-running keeps data. |
| 2. Node | Panel → Nodes → *Install command* (one-time token, 1 h) — or Panel → Nodes → *SSH* → *Auto install* | Installs the agent, Xray, Hysteria2, strongSwan, xl2tpd, pptpd and WireGuard tools, enrols with the token (mTLS certificate), starts the services; the node turns green in the panel. |
| 3. Update panel | *Update the panel* | Backup → replace binary → migrate → health check; automatic rollback of binary **and** database on failure. |
| 4. Update node | *Update a node* (or Panel → Nodes → SSH → *Update*) | Replaces agent and data planes; rolls back if the agent is not stable for 8 s or Xray fails. |

Prerequisites: a domain (A record) for the panel and one per node, CDN proxy
off for those records, port 80 free for certificates. Update the panel first,
then the nodes.

### Fresh install vs. restore (two separate paths)
- **Fresh install** (*Install the panel*) on an empty server always creates a
  new, independent panel: empty database, new master key and CA, new `admin`
  password and secret path. Nothing is copied from any other panel.
- **Restore / migration** only happens when you choose it explicitly: the
  release notes' *Restore a backup on a new server* command (installer
  `--restore FILE`), *Settings → Backup → Restore*, or *Migrate to another
  server*. Users, nodes, settings, admins (same passwords), the secret path
  and the certificate move with the backup; enrolled nodes keep trusting it.

### Adding a node
- **Command:** Panel → Nodes → *Add node* → *Install command* → run it as root
  on the node (Ubuntu 24.04). The one-time token (1 h) enrols the node with a
  certificate from the panel's CA; the node appears online within seconds.
- **From the panel over SSH:** Panel → Nodes → *Add node* → *SSH*: user, port,
  password or private key, and the server's **host-key fingerprint**
  (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` or the provider's
  console). A different server is refused before anything runs. *Start
  install* shows live output; *Update* and *Terminal* work the same way. The
  credentials are stored encrypted; delete them when no longer needed.

### SSL and domains
- Panel: Let's Encrypt for the panel domain (and the subscription domain, if
  different), renewed automatically.
- Nodes: TLS inbounds in ACME mode and Hysteria2 in *Let's Encrypt per node*
  mode obtain a certificate for **the domain of that node's host** (host SNI,
  else host address) and renew it 20 days before expiry. Create one host per
  node with that node's domain.
- A node has no web page: opening `https://node-domain` in a browser failing
  is not a VPN failure. The agent API port is firewalled to the panel.

### Backup, restore, migration
Settings → Backup (DB + keys), restore on the same panel or on a new server
with `install.sh --restore backup.tar.gz`, or *Migrate to another server* over
SSH. The updater keeps a backup of every update in `/var/lib/vaslid/backups/`.
Lost password: `vaslid-panel admin reset-password admin` on the panel server
(prints a new password once). Remove an extra admin/owner:
`vaslid-panel admin delete USER` (the last owner is protected).

### Private repository
If you keep a private copy of the repository, every release's notes contain
install/update commands that download through the GitHub API with a
fine-grained token (*Contents: read*), stored once in
`/etc/vaslid/github-token` (root, mode 600) and never placed on a command
line. Panel and nodes keep working without GitHub after installation.

## Versions
Semantic versions (v1.x keeps the API, the agent contract and the install commands compatible); tags with a suffix (`-rc.N`) are pre-releases. See [CHANGELOG.md](CHANGELOG.md).
Pinned data planes: Xray-core v26.3.27 (built from source), Hysteria v2.14.0,
strongSwan/xl2tpd/WireGuard from Ubuntu 24.04, pptpd 1.4.0 (Debian 12 package
with sha256 pin).

## Troubleshooting
See the Persian admin guide, section *رفع خطا*: [docs/admin-guide-fa.md](docs/admin-guide-fa.md#۱۰-رفع-خطا).
Logs: `journalctl -u vaslid-panel` (panel), `journalctl -u vaslid-agent`
(node). The node page in the panel shows each service and the last error.

## Security
- Secrets (PSKs, private keys, SSH credentials, TOTP seeds) are sealed with
  AES-256-GCM in the database; private keys are never returned by the API.
- Panel ⇄ node: mutual TLS 1.3 with a private CA; the agent port only accepts
  the panel (certificate and firewall).
- Sessions: HttpOnly/Secure/SameSite=Strict cookie, CSRF token + Origin check,
  CSP, login rate limit, argon2id passwords, TOTP, RBAC, audit log.
- Installers and updaters verify sha256 checksums pinned in the release.
Report vulnerabilities privately: [SECURITY.md](SECURITY.md).

## Known limitations
Honest list in [docs/known-gaps.md](docs/known-gaps.md). Highlights:
- **Cross-node speed limit:** per node by default (a user on two nodes can
  get twice the limit); the optional *shared total* splits the limit by
  demand (measured: 20 + 20 of 40 Mbit/s on two nodes, 37–40 on one); a
  re-split takes 10–20 s.
- **Quota overshoot:** byte leases enforced on each node; never zero:
  measured ≤ 0.2 MiB at 20 Mbit/s, ≤ 9.2 MiB at 100, ≤ 25 MiB at 500 Mbit/s
  per node and ≤ 14.4 MiB without a speed limit (2 nodes); up to 35 MiB
  without a limit with 5000 users on the nodes.
- Xray connections are cut per connection (other users behind the same IP
  stay connected); a connection without a known client port (e.g. behind a
  CDN) is cut by IP only when no other user is known on that IP.
- PPTP is insecure by design (MS-CHAPv2/MPPE): off by default, shown with a
  warning, only for legacy devices.
- Not covered by v1.0.0: Ubuntu 26.04, more than 5000 users or 2 nodes
  (not measured), physical client devices other than iPhone.

## Development
```bash
make web    # build the Vue UI into internal/webui/dist
make test   # gofmt, go vet, go test -race ./...
make e2e    # real Xray tunnels (builds Xray v26.3.27)
make build  # bin/vaslid-panel, bin/vaslid-agent
```
Start with the [developer guide](docs/developer-guide.md) (module boundaries,
adding endpoints/protocols, migrations, replacing the UI) and
[CONTRIBUTING.md](CONTRIBUTING.md). Requirement status:
[traceability](docs/requirements/traceability.md); real-server results:
[test evidence](docs/test-evidence.md).

---

## خلاصه فارسی
پنل وصلید یک پنل مدیریت VPN چندنودی است: Xray (VLESS/VMess/Trojan/Shadowsocks/REALITY)، Hysteria2، WireGuard، IKEv2، IPsec، L2TP و PPTP روی هر تعداد نود، با **یک حجم مشترک بین همه نودها و پروتکل‌ها**، محدودیت دستگاه و سرعت، رابط فارسی راست‌به‌چپ با تقویم شمسی و نصب یک‌دستوری.

- نصب: دستورهای نسخه‌دار و دارای checksum در صفحه [Releases](https://github.com/amindarwishorg/Vaslid-Panel/releases).
- راهنمای کامل مدیر: [docs/admin-guide-fa.md](docs/admin-guide-fa.md)
- وضعیت: نسخه پایدار v1.0.2 (راهنمای ارتقا، بازگشت و انتقال: [docs/upgrade-1.0.2.md](docs/upgrade-1.0.2.md))؛ IP اختصاصی هر کاربر: [docs/ip-pool.md](docs/ip-pool.md)؛ سیستم‌عامل پشتیبانی‌شده: Ubuntu 24.04 برای پنل و نودها. محدودیت‌های اندازه‌گیری‌شده در [docs/known-gaps.md](docs/known-gaps.md).
