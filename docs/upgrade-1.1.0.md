# Upgrade to v1.1.0, rollback, backup and migration

Persian summary: ابتدا از پنل بکاپ بگیرید و یک نسخه بیرون از سرور نگه دارید؛
سپس پنل را با «آپدیت پنل» و بعد نودها را یکی‌یکی با «آپدیت نود» ارتقا دهید.
لینک‌ها، کاربران، گروه‌ها و IPهای اختصاصی تغییر نمی‌کنند (آزمایش از v1.0.0،
v1.0.1 و v1.0.2). قابلیت‌های جدید IP (اشتراکی/عمومی) فقط روی نودهای v1.1.0 کار
می‌کنند؛ تا آپدیت نود، این IPها غیرفعال می‌مانند. پس از ارتقا یک بار «همگام‌سازی
IPهای نود» را بزنید.

## 1. Upgrade (from v1.0.0, v1.0.1 or v1.0.2)

Same procedure as docs/upgrade-1.0.2.md §1: backup → **update panel**
command of the v1.1.0 release (automatic pre-update backup, health check,
automatic restore of the previous binary and database on failure) → check
login, users and one subscription → **update node** on every node.

Database: schema 11 (migrations 0010 IP access/sync/auto cores, 0011 device
names). Existing IPs keep their meaning: every IP is `dedicated` (owned or
free); nothing becomes shared or public.

What users see: nothing changes in their links (real tests: v1.0.1 and
v1.0.2 → v1.1.0 byte-identical; v1.0.0 → v1.1.0 identical apart from
`fp=chrome` on TLS links, the v1.0.1 default). v1.0.0's "dedicated server"
model (a node whose hosts belong to a group with one user) keeps working
unchanged; it can be moved to IP ownership later on purpose (assign the
node's IP to the user, or make it selected), never automatically.

After the update:
1. Nodes → IP Pool → **Sync node IPs** on each node (adds the main IP and
   any address not in the pool yet as *available*; nobody may use a new
   address until you decide).
2. Optional: Settings → **Remove inactive devices automatically (days)**.

## 2. Rollback

**Panel**: as in v1.0.2 — install the previous version with the automatic
pre-update backup (`--restore`); the older binary refuses schema 11
(tested: rc.3 → v1.0.2 with `pre-update-v1.0.2-*.tar.gz`). Always pass
`--restore`: a v1.0.x installer run *without* it replaces the binary
before refusing the newer database, and the panel then does not start
until you run the v1.1.0 update-panel command again (v1.1.0 and later check
the database first and change nothing).

**Nodes**: run the older release's update-node command. Dedicated IPs keep
v1.0.2's rollback guard. **Selected/public IPs need agent v1.1.0**: on an
older agent the panel treats them as inactive (nobody is served on them;
fail-closed) until the node is updated again.

## 3. Backup, restore, migration

Unchanged procedures (docs/upgrade-1.0.2.md §3–§5). The backup contains the
IP access modes and member lists (`node_ip_users`). After a restore, the
post-restore review also compares the access of selected/public IPs with
what each node applied: an IP whose users or mode changed after the backup
is **disabled** (`restore_review_ip` in the activity log) until the admin
re-enables or changes it (real test, docs/test-evidence.md session 10).

## 4. Release approval

Releases are published by the workflow in the `release` environment
(tags `v*` only); repository rulesets keep every `v*` tag immutable and
let only admins create them. See docs/known-gaps.md item 49.
