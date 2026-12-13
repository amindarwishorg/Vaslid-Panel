# افزودن IP به نود آنلاین / Adding an IP to an online node (v1.6.0)

بخش فارسی اول است؛ English below.

## فارسی

این راهنما برای افزودن یک IP عمومی تازه به نودی است که در حال سرویس‌دهی
است، بدون نصب دوباره و بدون قطع کاربران IPهای قبلی. همه مراحل روی سرورهای
تست واقعی (AWS us-west-1 و Hetzner nbg1) اجرا و تأیید شده‌اند
(`docs/test-evidence.md`، جلسه ۱۹).

### پیش از شروع
- **اول دامنه، بعد Core.** برای هر IP یک رکورد DNS از نوع A (بدون پراکسی
  Cloudflare) بسازید و آن را در فرم IP، فیلد «دامنه» وارد کنید. اگر بعد از
  ساخت Coreها دامنه اضافه شود، Coreهای TLS و Hysteria2 موجود گواهی
  خودامضا نگه می‌دارند. در این حالت آن Coreها را حذف کنید و جادوگر را دوباره
  اجرا کنید.
- فایروال ارائه‌دهنده (Security Group در AWS، Firewall در Hetzner) باید
  پورت‌های Coreها و **TCP 80** را باز بگذارد. پورت ۸۰ برای صدور گواهی
  Let's Encrypt لازم است. فایروال سیستم‌عامل (ufw) را خود ایجنت باز می‌کند.

### AWS، روش ۱: Elastic IP روی ENI موجود
1. در AWS یک IP خصوصی ثانویه (Secondary private IP) به ENI بدهید. بعد یک
   Elastic IP بسازید و آن را به همان IP خصوصی وصل کنید (دستورهای
   `docs/ip-pool.md` §4).
2. در پنل، نود را باز کنید و به بخش IP Pool بروید. «شناسایی IPهای نود» را
   بزنید. IP تازه با برچسب «(not configured)» دیده می‌شود.
3. دکمه «تنظیم روی سیستم‌عامل نود» را بزنید. ایجنت آدرس را روی همان
   interface با prefix درست زیرشبکه اضافه می‌کند و بعد از ریبوت هم دوباره
   آن را اضافه می‌کند. ویرایش netplan لازم نیست. سپس همگام‌سازی خودکار اجرا
   می‌شود و IP با وضعیت «آماده» به Pool اضافه می‌شود.
4. در فرم IP دامنه را ثبت کنید، بعد «ایجاد خودکار Coreها» را بزنید. جادوگر
   پیش از بررسی Coreهای TLS منتظر می‌ماند تا گواهی Let's Encrypt صادر شود
   (حداکثر ۳ دقیقه). نتیجه موفق `cert_verified=true` است.
5. دسترسی هاست‌ها را تعیین کنید (عمومی، گروه یا کاربران انتخاب‌شده). هاست
   «بدون گروه» برای هیچ کاربری نمایش داده نمی‌شود.

### AWS، روش ۲: ENI تازه
1. یک ENI در همان زیرشبکه و با همان Security Group بسازید و به instance
   وصل کنید (`device-index` بعدی). سقف ENI و IP هر نوع instance را با
   `describe-instance-types` ببینید.
2. Elastic IP را به IP خصوصی ENI تازه وصل کنید.
3. Ubuntu کارت شبکه تازه را با DHCP بالا می‌آورد (در تست: `enp40s0`،
   metric 200). اگر IP دیگری را به ENI تازه اضافه کنید، در شناسایی
   «(not configured)» دیده می‌شود و همان دکمه، آدرس را روی interface درست
   (بر اساس MAC) تنظیم می‌کند.
4. بقیه مراحل مانند روش ۱ است. ترافیک IP تازه از همان IP خارج می‌شود.

### Hetzner: Floating IP
1. در Hetzner یک Floating IP بسازید و آن را به سرور Assign کنید.
2. در پنل، IP را دستی اضافه کنید: IP عمومی و محلی یکسان، نوع floating. با
   توکن فقط‌خواندنی Hetzner در «تنظیمات ← امنیت»، شناسایی هم آن را پیدا
   می‌کند. ایجنت آدرس را با `/32` روی interface اصلی می‌گذارد و در
   صورت نیاز دکمه «تنظیم روی سیستم‌عامل نود» هم هست.
3. دامنه، جادوگر و دسترسی مثل AWS.

### وضعیت آمادگی IP
| وضعیت | معنی |
|---|---|
| در حال پیکربندی | نود تغییر را هنوز اعمال نکرده است. |
| در انتظار گواهی | سفارش Let's Encrypt برای دامنه IP در جریان است. |
| آماده | آدرس روی نود هست ولی هنوز Coreای روی آن نیست. |
| آنلاین | Coreها روی این IP سرویس می‌دهند. |
| خطا | آدرس روی سیستم‌عامل نیست، گواهی صادر نشد، یا نود آفلاین است. جزئیات زیر برچسب نمایش داده می‌شود. |
| غیرفعال | IP غیرفعال شده است. |

### رفع اشکال (علت‌هایی که در تست واقعی پیدا شد)
- **گواهی خودامضا یا خطای TLS همراه با «address already in use»:** در نسخه‌های
  پیش از v1.6.0، اگر یک Core (مثلاً WebSocket روی پورت ۸۰) پورت ۸۰ را گرفته
  بود، همه سفارش‌ها و تمدیدهای گواهی شکست می‌خوردند. از v1.6.0 ایجنت پورت
  ۸۰ آدرس همان دامنه را فقط در مدت سفارش به یک listener موقت هدایت می‌کند.
  درخواست‌های دیگر به Core اصلی می‌رسند و بعد از سفارش هیچ قاعده‌ای باقی
  نمی‌ماند.
- **همه Coreها در جادوگر «خطا» نشان می‌دادند،** حتی REALITY و
  Shadowsocks، فقط چون صدور گواهی در جریان بود. این مشکل در v1.6.0 رفع
  شده است.
- **فقط بخشی از IPها پیدا می‌شد:** همگام‌سازی آدرس‌هایی را که روی
  سیستم‌عامل نبودند بی‌صدا رد می‌کرد. اکنون فهرست این آدرس‌ها همراه با
  دکمه تنظیم نمایش داده می‌شود.
- **Stop/Start در AWS** IP اصلی خودکار را عوض می‌کند (`docs/ip-pool.md` §4).
  به‌جای آن از Reboot استفاده کنید.

## English

### Before you start
- **Domain first.** Create an A record (not proxied) for the IP and enter it
  as the IP's domain *before* running the wizard. TLS and Hysteria2 cores
  created without a domain keep a self-signed certificate. Delete them and
  run the wizard again.
- The provider firewall (AWS security group, Hetzner Firewall) must allow
  the cores' ports and **TCP 80**, which Let's Encrypt HTTP-01 needs. The
  agent opens ufw itself.

### AWS: Elastic IP on the existing ENI
1. Assign a secondary private IP to the ENI, then allocate an Elastic IP and
   associate it with that private IP (`docs/ip-pool.md` §4).
2. IP Pool → *Detect node IPs*: the address shows as `(not configured)`.
3. Click *Configure on the node OS*. The agent checks the address against
   the EC2 metadata, adds it on the ENI's interface (found by MAC) with the
   subnet prefix, and re-adds it after a reboot. Netplan is not edited. The
   pool is then synced and the IP appears as *Ready*.
4. Set the domain, then run *Create cores automatically*. The wizard waits
   up to 3 min for the Let's Encrypt certificate before it checks the TLS
   cores; a good result is `cert_verified=true`.
5. Give the hosts an access mode (public, group or selected users).
   Ungrouped hosts are shown to nobody.

### AWS: new ENI
Create the ENI in the instance's subnet with the same security group and
attach it at the next device index. Then associate the Elastic IP with the
ENI's private IP. Ubuntu brings the new interface up with DHCP. Any further
address on that ENI is configured by the same button, on the right
interface. The remaining steps are the same as above.

### Hetzner Floating IP
Create the Floating IP and assign it to the server. Add it to the pool by
hand (public = local, kind floating); with a read-only Hetzner token in
Settings → Security, *Detect* finds it too. The agent adds it as /32 on the
main interface. Domain, wizard and access work as on AWS.

### Readiness states
- *Configuring*: the node has not applied the change yet.
- *Certificate pending*: a Let's Encrypt order is in progress.
- *Ready*: the address is on the node, but no core uses it yet.
- *Online*: cores serve on the address.
- *Error*: the address is missing on the OS, the certificate failed or the
  node is offline; the detail is shown under the badge.
- *Disabled*: the IP has been disabled.

### Root causes found on the real servers (fixed in v1.6.0)
- **ACME HTTP-01 failed with `address already in use`** whenever a core held
  port 80. The result was self-signed certificates and TLS errors: the
  owner's "TLS error" / "Port busy" report. The order now redirects port 80
  of the domain's own addresses to a temporary listener and passes other
  requests through to the real listener. The rules are removed afterwards
  and swept on start.
- **The wizard showed every core of the IP as failing** while one
  certificate was being issued. A certificate message now only affects the
  inbounds it names, and an order in progress is not an error.
- **Sync skipped provider addresses that were not on the OS**, without
  saying so. They are now listed, each with the configure button.
