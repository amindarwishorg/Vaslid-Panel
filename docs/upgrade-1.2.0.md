# Upgrade to v1.2.0, rollback, backup

Persian summary: ابتدا از پنل بکاپ بگیرید و یک نسخه بیرون از سرور نگه دارید؛
سپس پنل و بعد نودها را یکی‌یکی آپدیت کنید. لینک‌ها و دسترسی کاربران تغییر
نمی‌کند. هسته‌های مشترک IPsec (IKEv2، XAuth، L2TP) که روی چند IP کار می‌کردند،
به‌طور خودکار به یک هسته جدا برای هر IP تقسیم می‌شوند (همان پورت، همان PSK و
همان هویت سرور؛ پروفایل‌های کاربران همچنان کار می‌کنند). PPTP حذف شده است
(ناامن)؛ هسته‌ها و هاست‌های PPTP پاک می‌شوند و تاریخچه مصرف می‌ماند. نودهایی که
پیش از ارتقا IP اختصاصی داشتند در «مدل خروجی v1.1.0» می‌مانند؛ برای استفاده از
IP اصلی به‌صورت اختصاصی/اشتراکی و چند IP اختصاصی برای یک کاربر، پس از آپدیت
نود در صفحه IP Pool حالت خروجی را به «هر IP مستقل» تغییر دهید.

## 1. Upgrade (from v1.0.0, v1.0.1, v1.0.2 or v1.1.0)

Same procedure as before: backup → **update panel** command of the v1.2.0
release (automatic pre-update backup, health check, automatic restore of the
previous binary and database on failure) → check login, users and one
subscription → **update node** on every node.

Database: schema 12 (migration 0012):
- **Shared IPsec cores are split per IP.** A v1.0.1–v1.1.0 IKEv2/XAuth/L2TP
  core that answered on several pool IPs of a node becomes one core per IP
  (`<name> · <domain or IP>`), bound to that IP, with the same configuration,
  credentials, port and server identity; hosts keep their ids, groups and
  settings. Audit: `migration_ip_cores`.
- **PPTP removed.** PPTP cores and hosts are deleted (audit
  `migration_pptp_removed`); usage history stays. The node updater removes a
  Vaslid-managed `pptpd` (an admin's own `/etc/pptpd.conf` without the
  Vaslid marker is left alone).
- **Egress model per node.** Nodes with dedicated owners keep the v1.1.0
  model (`owner_egress`: an owner leaves from its own IP on every node-wide
  core). Other nodes use the v1.2.0 endpoint model (a session leaves from
  the IP it connected to). The IP pool page shows and switches the model.
- A user may own several dedicated IPs (also on one node).

Nodes: until a node runs agent v1.2.0 (feature `ip-cores`), the panel sends
it a v1.1.0-compatible state (one strongSwan connection per kind with the
union of the per-IP cores' users; the main IP stays public). Main-IP
ownership modes, several dedicated IPs per user on a node and per-IP
IPsec cores on non-main IPs are refused for such nodes with the reason.

## 2. Rollback

**Panel** (tested on real servers, rc.2 → v1.1.0 → rc.2): stop the panel,
install the previous binary and restore the automatic pre-update backup
(`vaslid-panel setup --restore /var/lib/vaslid/backups/pre-update-<version>-<time>.tar.gz --port <port>`).
The older binary refuses to start on schema 12 and leaves the database
untouched. Effects: the split IPsec cores and the deleted PPTP cores come
back only as they were in that backup (PPTP returns only from a backup
taken before the upgrade); changes made after the upgrade are lost.

After every restore (rollback, or going forward again by restoring a newer
backup):
- the nodes answer the restored panel only after **Nodes → take over
  nodes** (`POST /api/nodes/takeover`, owner only): a node refuses a panel
  instance older than the one that managed it last (split-brain guard);
- the post-restore review compares each node's applied state with the
  restored database and **disables** users whose credentials or access
  changed after the backup, and dedicated IPs whose owner changed (activity
  log `restore_review_users`). Re-enable them consciously. Going back and
  forth between two backups therefore ends with users held for review.

**Nodes**: run the older release's update-node command. A v1.1.0 agent with
a v1.2.0 panel gets the compatible state (above), fail-closed:
- a main IP that is not public keeps its mode on the node-wide cores (they
  leave from the main address): dedicated → its owner only, selected →
  its members, free/disabled → nobody;
- the per-IP IPsec cores are merged into one connection per kind on every
  address; a user is in it only if it would leave from its own active
  dedicated IP, or from the main IP while the main IP's mode allows it;
- a user owning a dedicated pool IP that the old agent cannot serve is
  refused on the whole node (v1.1.0 rule: never through another address).
The v1.1.0 node updater installs `pptpd` again, but no PPTP core exists,
so its configuration stays the package default. Updating such a node to
v1.2.0 again leaves that package installed but **disabled and stopped**
(the updater removes only a pptpd configuration marked as Vaslid's; an
unmarked one may be the admin's own). Remove it by hand if wanted:
`apt-get purge pptpd bcrelay` (tested on the AWS node, rc.3).

## 3. Backup and restore

The backup contains the v1.2.0 IP model (main IP ownership, several owners
per node, member lists, `owner_egress`, per-IP cores with their sealed
secrets); a v1.1.0 or older backup restored into v1.2.0 runs migration 0012
like an upgrade. Tests: `internal/backup` `TestBackupRestoreV120IPModel`,
`internal/db` `TestMigrationV110SplitsIPsecCores`.
