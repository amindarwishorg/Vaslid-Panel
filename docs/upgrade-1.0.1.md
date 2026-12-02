# Upgrading a production panel to v1.0.1 (do it yourself, when you decide)

Nothing in this release touched your production server. Recommended order:

1. **Read what changes for your users** — host access: hosts that had no
   group in v1.0.0 become explicitly **Public** (same access as before; the
   panel writes how many to the audit log). New hosts you create later start
   **Ungrouped** (nobody) until you make them Public or assign groups.
2. **Backup**: Settings → Backup → download (keep it off the server too).
   The updater also takes an automatic backup before it changes anything.
3. **Update the panel** with the release's *Update the panel* command (3).
   Check: login, Users count, a user's subscription page, Nodes all green.
   Your v1.0.0 nodes keep working with the v1.0.1 panel.
4. **Update the nodes** one by one (Nodes → SSH → Update, or command 4).
   After each: the node is green and its cores run.
5. Optional: TLS. Hosts → *Check connection* on your TLS hosts. If a node
   serves REALITY on 443 and TLS (Let's Encrypt) inbounds on other ports,
   v1.0.1 obtains the certificates with HTTP-01 only (port 80 must be open);
   records of VPN domains must be **DNS only** (grey cloud) for TCP/REALITY.
6. Optional: dedicated IPs — see [ip-pool.md](ip-pool.md).

**Rollback** (if something is wrong): panel — run the v1.0.0 *Restore a
backup* command with the automatic backup the updater printed
(`/var/lib/vaslid/backups/pre-update-v1.0.0-….tar.gz`) and `--domain
<your panel domain>`; this returns the database to the moment before the
update (changes made after the update are lost). Nodes — the v1.0.0 *Update
a node* command with `--version v1.0.0`. Do not roll back a node that has
dedicated IPs (release them first).

Persian / فارسی: پیش از آپدیت بکاپ بگیرید؛ هاست‌های بدون گروه نسخه قبل به
«عمومی» تبدیل می‌شوند و دسترسی کاربران تغییری نمی‌کند؛ هاست‌های جدید پیش‌فرض
«بدون گروه» هستند. ابتدا پنل و سپس نودها را یکی‌یکی آپدیت کنید. برای بازگشت،
دستور بازیابی بکاپ نسخه 1.0.0 را با بکاپ خودکار قبل از آپدیت اجرا کنید.
