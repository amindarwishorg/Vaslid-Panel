# Upgrade to v1.6.0, rollback, backup

Persian summary: ابتدا از پنل بکاپ بگیرید و یک نسخه بیرون از سرور نگه دارید؛
سپس پنل و بعد نودها را یکی‌یکی آپدیت کنید (اول نودهای خروجی تانل، بعد Relay).
کاربران، Coreها، Hostها، گروه‌ها و لینک‌های اشتراک بدون تغییر می‌مانند (schema
17 → 18، فقط یک جدول جدید برای مدیریت نسخه Xray). اصلاحات تانل (آپلود و چند
اتصال هم‌زمان از تانل IPsec و WireGuard، موتورهای جدید wg-reality و
wg-hysteria2)، افزودن IP بدون ری‌استارت و مدیریت نسخه Xray فقط با agent جدید
فعال می‌شوند. اپ Vaslid VPN را از پنل (برنامه → نسخه‌ها) به 1.3.0 به‌روز کنید؛
اپ‌های 1.0.0 تا 1.2.0 با پنل جدید کار می‌کنند و ورودشان بعد از آپدیت اپ می‌ماند.

## راهنمای امن ارتقا از v1.3.0 / v1.4.x / v1.5.0 (برای مالک)

1. **بکاپ:** Settings → Backup → Download. فایل را بیرون از سرور نگه دارید.
2. **پنل:** دستور «Update panel» صفحه Release نسخه v1.6.0 را اجرا کنید (sha256 در
   خود دستور بررسی می‌شود). آپدیت‌کننده قبل از آپدیت بکاپ می‌گیرد، Migration را تا
   schema 18 اجرا می‌کند و اگر سلامت پنل تأیید نشود، نسخه قبلی را برمی‌گرداند.
3. **بررسی:** ورود، فهرست کاربران، یک لینک اشتراک.
4. **نودها:** دستور «Update node» همان Release را روی هر نود اجرا کنید، یکی‌یکی
   (ابتدا نودهای خروجی تانل‌ها، سپس Relay). نسخه Xray که از «مدیریت نسخه Xray»
   انتخاب کرده باشید با آپدیت نود عوض نمی‌شود.
5. **بعد از آپدیت:**
   - هسته‌های IKEv2 و Hysteria2 خودکار با گواهی Self-signed روی IPهایی که
     دامنه دارند، در اولین اجرا به Let's Encrypt منتقل می‌شوند (اندروید گواهی
     Self-signed را برای IKEv2 رد می‌کند؛ لینک‌های Hysteria2 دیگر `insecure=1`
     ندارند و کاربران باید اشتراک را یک بار به‌روز کنند). هسته‌ای که مدیر دستی تغییر داده دست نمی‌خورد.
   - به‌روزرسانی خودکار Xray برای همه نودها خاموش است تا خودتان روشن کنید.
   - بعد از بازگرداندن بکاپ، دستگاهی که بعد از بکاپ لغو شده بود لغو می‌ماند؛ همه
     کاربران اپ دوباره با کد وارد می‌شوند (مثل قبل).
6. **بازگشت:** آپدیت‌کننده در خطا خودش برمی‌گرداند. برای بازگشت دستی install.sh نسخه
   قبلی را با `--restore` و بکاپ قبل از آپدیت اجرا کنید و نودها را با update-node.sh
   همان نسخه برگردانید. باینری قدیمی روی دیتابیس schema 18 اجرا نمی‌شود («database
   schema v18 is newer than this binary») — فقط بازگرداندن بکاپ.

## English

- **Schema 18** (migration 0018, additive): table `node_xray` (per node: automatic
  Xray updates, off by default, and the last automatic result). Tested: v1.3.0,
  v1.4.2 and v1.5.0 → v1.6.0 kept users, groups, cores, hosts, nodes and every
  subscription (only the two documented v1.3.0 differences: `speed_scope` and the
  VMess `scy`); v1.5.0 refuses the migrated database.
- **Agent 1.6.0** (contract 1; new features `cert_status`, `xray_manager`,
  `configure_ip`, `tunnel_carriers`):
  - relay: clients' DF packets are fragmented inside the tunnel and get a fresh IP
    ID (uploads and many concurrent flows through WireGuard and IPsec tunnels);
    DNAT conntrack entries are flushed when a port changes tunnel; a disabled
    tunnel releases UDP 500/4500;
  - carrier engines wg-reality (WireGuard over VLESS+REALITY/TCP) and wg-hysteria2
    (WireGuard over Hysteria2/QUIC): both ends need agent 1.6.0;
  - client IPsec children with a 1024-packet replay window;
  - provider addresses configured on the OS from the panel (AWS ENI/EIP, Hetzner
    Floating IP), ACME challenge when port 80 is taken, certificate state report;
  - Xray version manager (download from XTLS/Xray-core with the release digest,
    `xray run -test`, smoke test, switch back on failure; a systemd drop-in that
    node and panel updates keep);
  - enabling or disabling a pool IP is applied to Xray live (no restart);
  - device limit and shared speed limit react within seconds (the node
    wakes the panel).
  Older agents keep working with the new panel; the new features stay hidden or
  refused for them.
- **After the panel update:** automatic self-signed IKEv2 and Hysteria2 cores of
  an IP that has a domain switch to Let's Encrypt at the first start (audit
  `ikev2_acme` / `hysteria2_acme`). Hysteria2 links lose `insecure=1`: clients
  refresh their subscription once. Cores the admin changed are left alone.
- **App 1.3.0**: Legal section with operator information, optional hiding of the
  verified exit IP (display only), texts customisable from the panel. Upgrades
  from 1.0.0, 1.1.0 and 1.2.0 keep the login (same signing key).
- **Rollback**: restore the pre-update backup with the previous version's
  installer (`--restore`); an older binary refuses schema 18.
