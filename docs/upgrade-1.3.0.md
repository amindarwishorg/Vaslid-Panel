# Upgrade to v1.3.0, rollback, backup

Persian summary: ابتدا از پنل بکاپ بگیرید و یک نسخه بیرون از سرور نگه دارید؛
سپس پنل و بعد نودها را یکی‌یکی آپدیت کنید. لینک‌ها، پروفایل‌ها و دسترسی
کاربران تغییر نمی‌کند. نسخه ۱.۳.۰ اپلیکیشن اندروید «Vaslid VPN» را اضافه
می‌کند (صفحه «اپلیکیشن» در پنل)؛ تا وقتی فایل APK بارگذاری نکنید و کد ورود
نسازید، کاربران چیزی نمی‌بینند. نودها را حتماً آپدیت کنید: قانون امنیتی جدید
(دسترسی کاربران از طریق پروکسی به IPهای خود نود بسته می‌شود) و درخواست سریع
سهم حجم (byte lease v2) فقط با agent جدید فعال است.

## 1. Upgrade (from v1.0.0, v1.0.1, v1.0.2, v1.1.0 or v1.2.0)

Same procedure as before: backup → **update panel** command of the v1.3.0
release (automatic pre-update backup, health check, automatic restore of the
previous binary and database on failure) → check login, users and one
subscription → **update node** on every node.

Database: schema 13 (migration 0013): new tables for the app (`app_access`,
`app_devices`, `app_tokens`, `app_releases`, download counters and tickets,
`app_events`) and `node_ips.geo` (optional IP location for the app). No
existing row changes.

Nodes:
- Until a node runs agent v1.3.0 (feature `lease-wait`) it gets its byte
  leases at the regular 5 s cycle only (as in v1.2.0); everything else works
  unchanged.
- Agent v1.3.0 rejects proxied traffic to the node's own addresses (security
  review finding 103): Xray in the kernel (`VASLID-OUT`, `--dst-type LOCAL`),
  Hysteria2 in its ACL. A user who relied on reaching a service on the node
  itself through the proxy loses that (intended).
- Agent v1.3.0 also keeps tunnel clients (WireGuard, IKEv2, XAuth,
  L2TP/PPP) off the node itself (finding 106): from the client pools only
  ICMP and DNS (port 53) reach the node; a service on the node that tunnel
  users relied on (for example a web page on the node's address) is no
  longer reachable through the tunnel (intended).
- Agent v1.3.0 obtains a second, RSA Let's Encrypt certificate for IKEv2
  cores with the `acme` source (Android's built-in IKEv2 accepts RSA only);
  until it is issued charon keeps the current certificate. Clients see the
  same domain under a public Let's Encrypt root, so profiles stay valid.
- Node binaries: Xray-core v26.3.27 and Hysteria app/v2.14.0 rebuilt with
  patched dependencies; links and client profiles are unchanged.

New, optional:
- **App** page: upload a signed Vaslid VPN APK (the release assets of the
  app), then give users access and a login code (docs/app.md).
- **Settings → Security → Hetzner Cloud token** (owner only) for Floating IP
  discovery (docs/ip-pool.md §6.1). Without it nothing changes.

## 2. Rollback

**Panel**: stop the panel, install the previous binary and restore the
automatic pre-update backup
(`vaslid-panel setup --restore /var/lib/vaslid/backups/pre-update-<version>-<time>.tar.gz --port <port>`).
An older binary refuses to start on schema 13 and leaves the database
untouched. Effects: the app tables do not exist in the older version;
devices enrolled after the upgrade must log in again after going forward
again from that backup; changes made after the upgrade are lost. After
every restore: **Nodes → take over nodes**, then review the users the
post-restore review disabled (as in docs/upgrade-1.2.0.md §2).

**Nodes**: run the older release's update-node command. A v1.2.0 agent with
a v1.3.0 panel works with leases at the regular cycle; the own-address rule
of findings 103 and 106 are then absent again.

## 3. Backup and restore

The backup contains the app's state (devices, tokens as hashes, releases)
and, new in v1.3.0, the uploaded APK files (`app/releases/<sha256>.apk`),
so downloads and in-app updates keep working after a restore or a panel
migration. A v1.2.0 or older backup restored into v1.3.0 runs migration 0013
like an upgrade. Tests: `internal/backup` `TestBackupRestoreRoundTrip`
(APK files included, foreign names refused).
