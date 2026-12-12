# Upgrade to v1.5.0, rollback, backup

Persian summary: ابتدا از پنل بکاپ بگیرید و یک نسخه بیرون از سرور نگه دارید؛
سپس پنل و بعد نودها را یکی‌یکی آپدیت کنید. کاربران، Coreها، Hostها، گروه‌ها و
لینک‌های اشتراک بدون تغییر می‌مانند (schema 16 → 17، فقط ستون‌های جدید برای
دستگاه‌های خارجی). نودها را حتماً آپدیت کنید: اصلاحات IKEv2 (MSS برای مسیرهای با
MTU کم، عبور IPsec از تانل IPsec، رد نشدن دستگاه خارجی هنگام رد شدن دستگاه سوم)
فقط با agent جدید فعال می‌شوند. اپ Vaslid VPN را از پنل (برنامه → نسخه‌ها) به 1.2.0
به‌روز کنید؛ اپ‌های 1.0.0 و 1.1.0 با پنل جدید کار می‌کنند.

## راهنمای امن ارتقا از v1.3.0 / v1.4.x (برای مالک)

1. **بکاپ:** Settings → Backup → Download. فایل را بیرون از سرور نگه دارید.
2. **پنل:** دستور «Update panel» صفحه Release نسخه v1.5.0 را اجرا کنید (sha256 در
   خود دستور بررسی می‌شود). آپدیت‌کننده قبل از آپدیت بکاپ می‌گیرد، Migration را تا
   schema 17 اجرا می‌کند و اگر سلامت پنل تأیید نشود، نسخه قبلی را برمی‌گرداند.
3. **بررسی:** ورود، فهرست کاربران، یک لینک اشتراک.
4. **نودها:** دستور «Update node» همان Release را روی هر نود اجرا کنید، یکی‌یکی
   (ابتدا نود خروجی تانل‌ها، سپس Relay).
5. **بعد از آپدیت:**
   - تانل IPsec در حالت Strict حالا IKEv2، XAuth و L2TP را هم عبور می‌دهد (اگر نود
     خروجی 1.5.0 باشد). پیش از آن این پروتکل‌ها روی آن تانل «عبور داده نمی‌شوند» بودند.
   - روی هر آدرس Relay فقط یک تانل می‌تواند UDP 500/4500 را داشته باشد؛ صفحه تانل‌ها
     نام تانلی را که آن را گرفته نشان می‌دهد.
   - «دستگاه‌های خارجی» (صفحه کاربر → برنامه): برای V2Box و برنامه‌های دیگر یک لینک
     اشتراک و Credential جدا بسازید؛ هر کدام یک دستگاه حساب می‌شود و جدا لغو می‌شود.
     لینک اصلی کاربر مثل قبل کار می‌کند.
   - «درباره» اپ از برنامه → تنظیمات قابل تنظیم است؛ بخش حقوقی و مجوزها همیشه می‌ماند.
6. **بازگشت:** آپدیت‌کننده در خطا خودش برمی‌گرداند. برای بازگشت دستی install.sh نسخه
   قبلی را با `--restore` و بکاپ قبل از آپدیت اجرا کنید و نودها را با update-node.sh
   همان نسخه برگردانید. باینری قدیمی روی دیتابیس schema 17 اجرا نمی‌شود («database
   schema v17 is newer than this binary») — فقط بازگرداندن بکاپ.

## English

- **Schema 17** (migration 0017, additive): `app_devices.kind` (`app` default,
  `external`) and `app_devices.sub_token` (unique when set). Existing rows are app
  devices; nothing else changes. Tested: chain v1.3.0 → v1.4.0 → v1.4.2 → v1.5.0
  and the direct jump v1.3.0 → v1.5.0 kept users, groups, cores, hosts, nodes and
  every subscription (test-evidence session 18).
- **Agent 1.5.0** (contract 1, feature `tun_ipsec_clients`):
  - client IPsec children bound to a strict IPsec tunnel's XFRM interface
    (`if_id_in`), so IKEv2/XAuth/L2TP pass through the IPsec tunnel engine;
  - the tunnel mark is cleared on decrypted IPsec packets (IKEv2 through a
    WireGuard relay carried no data);
  - MSS clamp for IPsec clients 1320 (was 1360) and for IPsec clients behind a
    relay tunnel MTU − 88 − 40;
  - an address kick (device limit) no longer cuts a device credential behind the
    same address.
  Older agents keep working with the new panel; the panel marks IPsec clients
  through an IPsec tunnel as not carried until the exit node runs 1.5.0.
- **App 1.2.0**: server and protocol tabs, real ping (setup time and RTT shown
  separately, IKE round trip for IPsec), refresh that keeps the selection and
  reconnects only when the endpoint's connection data changed, About from the
  panel, charon helper TUN MTU 1360 (relay paths: the panel's MTU).
- **Rollback**: restore the pre-update backup with the previous version's
  installer (`--restore`); an older binary refuses schema 17.
