# Upgrade to v1.7.0, rollback, backup

Persian summary: ابتدا از پنل بکاپ بگیرید و یک نسخه بیرون از سرور نگه دارید؛
سپس پنل و بعد نودها را یکی‌یکی آپدیت کنید (اول نودهای خروجی تانل، بعد Relay).
کاربران، Coreها، Hostها، گروه‌ها و لینک‌های اشتراک بدون تغییر می‌مانند (schema
18 → 19، فقط چهار ستون جدید برای «به‌روزرسانی پروتکل‌های همه کاربران»).
اصلاحات تانل (آپلود WireGuard از تانل wg-hysteria2 و wg-reality، UDP
Shadowsocks از تانل) فقط با agent جدید روی **هر دو** سر تانل فعال می‌شوند.
پورت ورودی UDP بعضی هسته‌های Shadowsocks در تانل‌ها عوض می‌شود (با TCP یکی
می‌شود): کاربران یک بار اشتراک را به‌روز کنند؛ اپ خودکار به‌روز می‌شود. اپ
Vaslid VPN را از پنل (برنامه → نسخه‌ها) به 1.4.0 به‌روز کنید؛ اپ‌های قدیمی‌تر
با پنل جدید کار می‌کنند (در وضعیت «به‌روزرسانی همه» «پشتیبانی نمی‌شود»
نشان داده می‌شوند).

## راهنمای امن ارتقا از v1.3.0 / v1.4.x / v1.5.0 / v1.6.0

1. **بکاپ:** Settings → Backup → Download. فایل را بیرون از سرور نگه دارید.
2. **پنل:** دستور «Update panel» صفحه Release نسخه v1.7.0 را اجرا کنید (sha256
   در خود دستور بررسی می‌شود). آپدیت‌کننده قبل از آپدیت بکاپ می‌گیرد، Migration
   را تا schema 19 اجرا می‌کند و اگر سلامت پنل تأیید نشود نسخه قبلی را برمی‌گرداند.
3. **نودها:** دستور «Update node» را روی هر نود اجرا کنید (اول خروجی‌ها، بعد
   Relay). agent جدید بافر UDP سیستم را بالا می‌برد (فقط افزایش) و Carrierهای
   تانل را یک بار ری‌استارت می‌کند (چند ثانیه قطعی همان تانل).
4. **بازگشت:** باینری قدیمی روی دیتابیس schema 19 اجرا نمی‌شود؛ install.sh نسخه
   قبلی را با `--restore` و بکاپ قبل از آپدیت اجرا کنید.

## English

- **Schema 19** (migration 0019, additive): `app_devices.cfg_rev_received`,
  `cfg_rev_applied`, `cfg_rev_error`, `cfg_rev_at`. Older panels ignore them.
- **Agents:** the framed wg-reality carrier is used only when both ends report
  `tunnel_framed`; until then the v1.6.0 carrier keeps running. The agent raises
  `net.core.rmem_default` (4 MiB), `wmem_default` (1 MiB), `rmem_max`/`wmem_max`
  (16 MiB) and `netdev_max_backlog` (5000) when lower, and restarts the carriers
  once to pick them up.
- **Relay ports:** an Xray exit port carried over TCP and UDP (Shadowsocks) gets
  one ingress port; a v1.6.0 split pair is joined on its TCP port (the UDP
  ingress port changes). Subscriptions and the app follow on their next refresh.
- **App settings** saved by v1.6.0 keep their behaviour: every new setting's zero
  value is the old behaviour.
- **Rollback:** restore the pre-upgrade backup with the previous release's
  installer (`--restore`); then update the nodes with that release's
  `update-node.sh`. A v1.6.0 agent next to a v1.7.0 agent keeps the unframed
  carrier (the panel sends `framed` only when both support it).
