# Upgrade to v1.0.2, rollback, backup and migration

Persian summary: ابتدا از پنل بکاپ بگیرید و یک نسخه بیرون از سرور نگه دارید؛
سپس پنل را با دستور «آپدیت پنل» و بعد نودها را یکی‌یکی با «آپدیت نود» ارتقا
دهید. لینک‌ها، کاربران و دسترسی‌ها تغییر نمی‌کنند. برای بازگشت، نسخه قبلی را با
بکاپ خودکار قبل از ارتقا نصب کنید (پایین). برای انتقال پنل به سرور دیگر از
«تنظیمات → انتقال به سرور دیگر» استفاده کنید و سپس رکورد DNS دامنه پنل را به
سرور جدید تغییر دهید؛ پنل قدیمی به‌طور خودکار از نودها کنار گذاشته می‌شود.

## 1. Upgrade (from v1.0.0 or v1.0.1)

1. Settings → Backup: download a backup and keep a copy off the server (it
   holds the master key and the node CA: treat it like a password).
2. Run the **update panel** command of the v1.0.2 release. The updater
   takes its own backup first (`/var/lib/vaslid/backups/pre-update-*`),
   checks the panel's health and restores the previous binary and database
   if the new one is not healthy.
3. Check: login, the number of users, one user's subscription page.
4. Update the nodes one by one (Nodes → SSH → Update, *Update via agent*,
   or the **update node** command). Nodes on v1.0.1 keep working meanwhile.
5. Hosts → *Check connection* on TLS hosts. DNS records of nodes must be
   DNS only (grey cloud) with port 80 open (Let's Encrypt HTTP-01).

What changes for users: nothing in their links (real tests: v1.0.1 → v1.0.2
byte-identical; v1.0.0 → v1.0.2 identical apart from `fp=chrome` on TLS
links, the v1.0.1 default). Dedicated-IP owners get one more host per IP
(L2TP on their own IP), created Ungrouped like every automatic host.

## 2. Rollback

**Panel**: install the previous version with its own installer and the
automatic backup taken before the update (the older binary refuses the
newer database, so the backup is required):

```bash
# e.g. back to v1.0.1: the v1.0.1 install command from its release notes, with
bash install.sh --domain PANEL_DOMAIN --restore /var/lib/vaslid/backups/pre-update-v1.0.1-<time>.tar.gz --yes
```

Real test: v1.0.0 → v1.0.2-rc.5 → back to v1.0.0 with the pre-update
backup: every subscription byte-identical to the original. Data written
after the update is lost (it is not in the backup).

**Nodes**: run the older release's update-node command. A v1.0.2 node
installed a guard that runs before every agent start: an older agent on a
node with dedicated IPs is made safe automatically (no dedicated address
used, shared users leave from the main address, owners held off by the
panel, ownership kept). Updating to v1.0.2 again restores the pool. Tested
rc → v1.0.1 → v1.0.0 (including a reboot) → rc with real traffic.

## 3. Restore

Settings → Restore (owner), or on the server
`vaslid-panel setup --restore FILE --domain DOMAIN`.

- Refused (nothing changed): a damaged or altered archive (sha256 of every
  member), a master key that does not belong to the database, a backup of a
  newer schema, not enough disk space. An interrupted restore is rolled back
  to the previous state at the next start.
- The restored panel gets a new **instance generation**: every node it
  reaches refuses the panel the backup came from (no two panels driving the
  same nodes).
- **Usage collected after the backup** (by the old panel, until the restored
  one reaches the nodes) is charged once at the first collection
  (audit entry *usage_reconciled*). Real test: identical usage of every
  user on both panels after a migration and after the take-back.
- **Changes made after the backup** (post-restore review): before the
  restored panel pushes anything to a node it compares that node's applied
  state (per-user credential digests and dedicated-IP owners; no secrets
  leave the node) with its own. Users whose links were reset after the
  backup and users disabled or deleted after it are **disabled** (their
  restored credentials were revoked); a dedicated IP that changed owner is
  **disabled**; each is listed in the activity log (*restore_review_users*,
  *restore_review_ip*) for the admin to re-enable or reset consciously.
  Nodes whose last state is older than the backup are not compared. Users
  created after the backup are not in it (create them again).

## 4. Migration to another server

Settings → *Migrate to another server* (owner): the panel copies itself and
a fresh backup to the new server over SSH (host key fingerprint required)
and restores it there with the same domain. Then:

1. Point the panel domain's A record to the new server. The nodes admit the
   new address within about a minute of the DNS change and the new panel
   takes them over (generation raised); the old panel shows the nodes as
   *managed by another panel instance*.
2. Users keep their subscription links (same domain).
3. To return to the old server: point DNS back, then on the old panel
   Nodes → *Take over nodes*.

Another domain: keep the old domain resolving to the new server until the
nodes are re-installed from the new panel (the nodes admit only the
addresses of the domain they were enrolled with; known-gaps 33).

## 5. Backup files

A backup contains the master key, the node CA and every secret. Keep it
mode 600, transfer it only over SSH/HTTPS, never by e-mail or chat. The
panel keeps the 3 newest pre-restore copies and the updater's pre-update
backups in `/var/lib/vaslid` (root only).
