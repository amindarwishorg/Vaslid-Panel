# Upgrade to v1.4.0, rollback, backup

Persian summary: ابتدا از پنل بکاپ بگیرید و یک نسخه بیرون از سرور نگه دارید؛
سپس پنل و بعد نودها را یکی‌یکی آپدیت کنید. لینک‌ها، پروفایل‌ها و دسترسی
کاربران تغییر نمی‌کند. پس از آپدیت هیچ تانلی وجود ندارد و همه نودها مثل قبل
«نود خروجی» هستند؛ بخش «تانل‌ها» اختیاری است. نودها را حتماً آپدیت کنید: رفع
محدودیت دستگاه برای هسته‌های وابسته به IP (F-140-03) و ثبت حجم WireGuard
(F-140-01) فقط با agent جدید فعال است.

## راهنمای امن ارتقای پنل عملیاتی از v1.3.0 (برای مالک)

این مراحل روی یک محیط آزمایشی مشابه محیط واقعی (پنل و دو نود v1.3.0، پنج IP مستقل،
کاربران با حجم مصرفی، اپ 1.0.0 متصل) دقیقاً با همین دستورها آزمایش شد: کاربران، حجم
مصرفی، تاریخ انقضا، Coreها، Hostها، مالکیت IPها و محتوای لینک‌های اشتراک بدون تغییر
ماندند و اتصال اپ در تمام مدت برقرار ماند (docs/test-evidence.md، session 17).

1. **بکاپ:** در پنل، Settings → Backup → Download. فایل را بیرون از سرور نگه دارید.
2. **پنل:** دستور «Update panel» را از صفحه Release نسخه v1.4.0 در GitHub اجرا کنید
   (دستور شامل sha256 است و قبل از اجرا آن را بررسی می‌کند). آپدیت‌کننده خودش یک بکاپ
   قبل از آپدیت می‌گیرد، Migrationها (تا schema 16) را اجرا می‌کند و اگر سلامت پنل تأیید
   نشود، باینری و دیتابیس قبلی را خودکار برمی‌گرداند.
3. **بررسی:** ورود به پنل، فهرست کاربران، یک لینک اشتراک. نودهای v1.3.0 در این مرحله
   بدون تغییر کار می‌کنند (اپ روی آن‌ها با Credential کاربر وصل می‌شود).
4. **نودها:** روی هر نود دستور «Update node» همان Release را اجرا کنید (یا از پنل:
   Nodes → SSH → Update). نودها را یکی‌یکی آپدیت کنید.
5. **بعد از آپدیت:** هیچ Tunnel‌ای ساخته نمی‌شود و همه کاربران مثل قبل Direct هستند.
   دستگاه‌های ثبت‌شده اپ به‌طور خودکار Credential اختصاصی می‌گیرند؛ لغو یک دستگاه از این
   پس فقط همان دستگاه را قطع می‌کند. لینک‌های VMess در به‌روزرسانی بعدی اشتراک رمز
   aes-128-gcm را صریحاً اعلام می‌کنند (لینک‌های قبلی همچنان کار می‌کنند).
6. **بازگشت (در صورت نیاز):** آپدیت‌کننده در خطا خودش برمی‌گرداند. برای بازگشت دستی،
   install.sh نسخه v1.3.0 را با `--restore` و فایل بکاپ قبل از آپدیت اجرا کنید
   (`/var/lib/vaslid/backups/pre-update-v1.3.0-*.tar.gz`) و سپس نودها را هم با
   update-node.sh نسخه v1.3.0 برگردانید (بازگرداندن بکاپ قبل از آپدیت و Agent نسخه
   v1.3.0 در نسخه‌های آزمایشی قبلی آزمایش شده است؛ ترکیب پنل v1.3.0 با نود v1.4.0
   آزمایش نشده است، پس نودها را هم برگردانید).

## Owner's checklist: upgrading the production panel from v1.3.0

Tested with exactly these steps on a test environment shaped like production
(v1.3.0 panel and two nodes from the published installers, five IPs of every
kind, users with usage, app 1.0.0 connected): users, usage, expiry, cores,
hosts, IP ownership and subscription content were unchanged, and the app stayed
connected throughout (docs/test-evidence.md, session 17).

1. Take a backup (Settings → Backup) and keep a copy off the server.
2. Run the release's **Update panel** command (sha256 pinned). It makes its own
   pre-update backup, migrates to schema 16 and rolls back automatically if the
   health check fails.
3. Check login, users and one subscription; v1.3.0 nodes keep working (the app
   uses the user's credentials on them).
4. Update every node with the release's **Update node** command, one at a time.
5. Afterwards: no tunnel exists, every user is direct as before; registered app
   devices get their own credentials automatically; VMess links name
   aes-128-gcm at the next subscription refresh (old links keep working).
6. Rollback if ever needed: the updater rolls back by itself on failure; by
   hand, run v1.3.0's install.sh with `--restore` and the pre-update backup,
   then put the nodes back on v1.3.0 (restore of the pre-update backup and the
   v1.3.0 agent rollback were tested on the RCs; a v1.3.0 panel with v1.4.0
   nodes was not tested, so roll the nodes back too).

## 1. Upgrade (from v1.0.0 … v1.3.0)

Same procedure as before:
1. Take a backup.
2. Run the **update panel** command of the v1.4.0 release. It makes an automatic pre-update backup, runs a health check, and on failure restores the previous binary and database automatically.
3. Check login, users and one subscription.
4. Run **update node** on every node.

**Database:** schema 16.
- Migration 0014: `users.speed_scope`. Every existing user keeps the scope the panel applied to it; the panel-wide setting becomes the default for new users and is `total` afterwards.
- Migration 0015: `nodes.role` (every existing node becomes `exit`), plus the new tables `tunnels`, `tunnel_cores`, `tunnel_ports`, `tunnel_events` and `tunnel_benchmarks`.
- Migration 0016: four columns on `app_devices` (each app device's own VPN credentials, W-16). At the panel's first start every registered device gets its credentials; the users' own credentials, links and profiles do not change.
- No existing row changes otherwise. There is no tunnel after the upgrade.

**Nodes (agent v1.4.0):**
- **Device limits:** a device over a user's limit is now refused on cores bound to a pool IP (F-140-03). Before, only its open connections were cut.
- **WireGuard accounting:** bytes of WireGuard peers removed between two collections are now charged (F-140-01).
- **Kernel quota backstop** (nftables) and the soft hold near the end of a quota.
- **Xray-core** v26.11.9.
- **App devices have their own VPN credentials** (W-16): on an updated node the app uses them; revoking or signing out a device ends only that device's connections, at once. Until a node is updated, the app keeps using the user's credentials there (as in v1.3.0), so nothing breaks during a staged update. Apps 1.0.0 and 1.1.0 need no update for this (the panel sends the credentials in the app config).
- **One upload limit per user on a node** (W-11): Xray, Hysteria2 and tunnels share the user's upload rate (nftables table `inet vaslid_ul`).
- **Old agents:** an agent older than v1.4.0 works with a v1.4.0 panel, but has neither the fixes above nor tunnels. A tunnel to or from such a node shows "agent does not support tunnels", and its users stay direct.

**New, optional:**
- **Tunnels** page (docs/tunnel.md): add a relay server, then create a tunnel to an exit IP. Users move to the relay only after the first healthy check. In strict mode (the default), clients that keep an old direct link must refresh their subscription.
- Per-user speed scope in the user form.

## 2. Rollback

**Panel:**
1. Stop the panel.
2. Install the previous binary.
3. Restore the automatic pre-update backup: `vaslid-panel setup --restore /var/lib/vaslid/backups/pre-update-<version>-<time>.tar.gz --port <port>`.

An older binary refuses to start on schema 15 and leaves the database untouched.

Effects:
- Tunnels, relays and per-user speed scopes do not exist in the older version, and changes made after the upgrade are lost.
- Disable every tunnel before rolling the panel back. Then the nodes remove the tunnel rules while they still talk to a v1.4.0 panel, and users' links point to the exit IPs again.

After every restore: **Nodes → take over nodes**, then review the users the
post-restore review disabled (as in docs/upgrade-1.2.0.md §2).

**Nodes:** run the older release's update-node command.
- An agent of v1.3.0 or older removes every tunnel rule and the tunnel IKE daemon at start (rollback guard, `TestRealRollbackGuard`), so its exit IPs are reachable directly again.
- A relay rolled back this way stops forwarding.

## 3. Backup and restore

The backup holds the whole database. That includes tunnels, relay roles,
port assignments, events and benchmarks. Tunnel keys are sealed like every
other secret, and the master key travels with the backup
(`TestBackupRestoreTunnels`: everything restored, no key in plain text).

**New in 1.4.0: a restore ends every app session.** A backup cannot know
what changed after it was made: an app device revoked later would be valid
again with the tokens in the backup. After a restore every Vaslid VPN
session has ended. Devices stay registered and count against the device
limit as before; users sign in again with the login code from their
subscription page. "Allow insecure Xray configurations" is set back to its
default (off); switch it on again if you need it
(`TestRestoreEndsAppSessionsAndInsecureMode`). The devices' own VPN
credentials are replaced too (new ones at the panel's start), so whatever an
old or lost phone kept stops working; device credentials are not part of the
post-restore review (only a user's own credentials are), so a restore does
not hold users because of their app devices (real test, session 17).

A v1.3.0 or older backup restored into v1.4.0 runs migrations 0014 and 0015,
like an upgrade (`TestMigrationV140SpeedScopePerUser`,
`TestMigrationV140TunnelsAdditive`).
