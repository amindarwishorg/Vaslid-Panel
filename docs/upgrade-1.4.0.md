# Upgrade to v1.4.0, rollback, backup

Persian summary: ابتدا از پنل بکاپ بگیرید و یک نسخه بیرون از سرور نگه دارید؛
سپس پنل و بعد نودها را یکی‌یکی آپدیت کنید. لینک‌ها، پروفایل‌ها و دسترسی
کاربران تغییر نمی‌کند. پس از آپدیت هیچ تانلی وجود ندارد و همه نودها مثل قبل
«نود خروجی» هستند؛ بخش «تانل‌ها» اختیاری است. نودها را حتماً آپدیت کنید: رفع
محدودیت دستگاه برای هسته‌های وابسته به IP (F-140-03) و ثبت حجم WireGuard
(F-140-01) فقط با agent جدید فعال است.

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
(`TestRestoreEndsAppSessionsAndInsecureMode`).

A v1.3.0 or older backup restored into v1.4.0 runs migrations 0014 and 0015,
like an upgrade (`TestMigrationV140SpeedScopePerUser`,
`TestMigrationV140TunnelsAdditive`).
