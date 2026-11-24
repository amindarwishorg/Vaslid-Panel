// Persian is the default language and the source text; English strings are
// looked up by the Persian text. Switching language flips RTL/LTR.
import { ref, watchEffect } from 'vue'

const stored = (() => { try { return localStorage.getItem('vsl_lang') } catch { return null } })()
export const lang = ref(stored === 'en' ? 'en' : 'fa')

if (typeof document !== 'undefined') watchEffect(() => {
  document.documentElement.lang = lang.value
  document.documentElement.dir = lang.value === 'fa' ? 'rtl' : 'ltr'
  try { localStorage.setItem('vsl_lang', lang.value) } catch { /* private mode */ }
})

const en = {
  'داشبورد': 'Dashboard', 'کاربران': 'Users', 'هاست‌ها': 'Hosts', 'گروه‌ها': 'Groups', 'نودها': 'Nodes', 'هسته‌ها': 'Cores', 'تنظیمات': 'Settings',
  'خروج': 'Log out', 'ورود': 'Log in', 'نام کاربری': 'Username', 'رمز عبور': 'Password', 'کد دو مرحله‌ای': 'Two-factor code',
  'اعلان‌ها': 'Notifications', 'تعداد کل کاربران': 'Total users', 'کاربران فعال': 'Active users', 'مصرف امروز': 'Today usage', 'نودهای متصل': 'Connected nodes',
  'پردازنده': 'CPU', 'حافظه': 'Memory', 'هارد': 'Disk', 'ترافیک لحظه‌ای': 'Live traffic', 'زمان روشن بودن سرور': 'Server uptime', 'هسته': 'core',
  'دانلود': 'Download', 'آپلود': 'Upload', 'ترافیک مصرفی': 'Traffic usage', 'همه نودها': 'All nodes', 'روز': 'day', 'فعال': 'Active', 'محدود شده': 'Limited',
  'منقضی': 'Expired', 'در انتظار فعال‌سازی': 'On hold', 'غیرفعال': 'Disabled', 'همه': 'All', 'آنلاین': 'Online', 'آفلاین': 'Offline',
  'وضعیت کاربران': 'User status', 'اتصال‌های ۲۴ ساعت گذشته': 'Connections (last 24h)', 'لیست نودها': 'Nodes', 'کشور': 'Country', 'ارائه‌دهنده': 'Provider',
  'ساخت کاربر جدید': 'New user', 'ساخت گروهی کاربر': 'Bulk create', 'جستجو': 'Search', 'همه گروه‌ها': 'All groups', 'بدون گروه': 'No group',
  'حجم (گیگابایت)': 'Data (GB)', 'خالی = نامحدود': 'empty = unlimited', 'تاریخ انقضا': 'Expiry date', 'محدودیت دستگاه': 'Device limit',
  'محدودیت سرعت (Mbps)': 'Speed limit (Mbps)', 'یادداشت': 'Note', 'شروع انقضا از اولین اتصال': 'Start expiry at first connection', 'گروه‌ها ': 'Groups',
  'ساخت کاربر': 'Create user', 'انصراف': 'Cancel', 'ذخیره': 'Save', 'حذف': 'Delete', 'ویرایش': 'Edit', 'پیشوند نام کاربری': 'Username prefix',
  'تعداد': 'Count', 'شروع از': 'Start from', 'ساخت کاربران گروهی': 'Create users', 'نامحدود': 'Unlimited', 'مصرف شده': 'Used', 'باقی‌مانده': 'Remaining',
  'روز باقی‌مانده': 'days left', '۱۰۰ کاربر پرمصرف': 'Top 100 users', 'بزودی تمام می‌شوند': 'Expiring soon', 'لینک‌ها': 'Links', 'دستگاه‌ها': 'Devices',
  'ریست لینک‌ها': 'Reset links', 'غیرفعال کردن': 'Disable', 'فعال کردن': 'Enable', 'حذف کاربر': 'Delete user', 'لینک اشتراک': 'Subscription link', 'کپی': 'Copy',
  'کپی شد': 'Copied', 'تایید': 'Confirm', 'آیا مطمئن هستید؟': 'Are you sure?', 'قبلی': 'Previous', 'بعدی': 'Next', 'در هر صفحه': 'per page',
  'انتخاب همه': 'Select all', 'تغییر وضعیت انتخاب‌شده‌ها': 'Change status of selected', 'حذف انتخاب‌شده‌ها': 'Delete selected',
  'افزودن هاست جدید': 'New host', 'نام نمایشی': 'Display name', 'آدرس': 'Address', 'پروتکل': 'Protocol', 'اینباند': 'Inbound', 'پورت': 'Port',
  'افزودن نود جدید': 'New node', 'نام نود': 'Node name', 'آدرس سرور': 'Server address', 'پورت ایجنت': 'Agent port', 'ضریب مصرف': 'Usage ratio',
  'همگام‌سازی': 'Sync', 'دستور نصب': 'Install command', 'افزودن گروه جدید': 'New group', 'نام گروه': 'Group name', 'کاربران این گروه': 'Members',
  'ساخت گروه': 'Create group', 'افزودن هسته': 'Add core', 'نام هسته': 'Core name', 'روی هیچ نودی فعال نیست': 'Not active on any node',
  'ورود و امنیت': 'Login & security', 'تغییر رمز عبور': 'Change password', 'ورود دو مرحله‌ای': 'Two-factor login', 'مدیریت ادمین‌ها': 'Admins',
  'آدرس پنل و لینک اشتراک': 'Panel & subscription address', 'گواهی SSL': 'SSL certificate', 'کلید API': 'API keys', 'بکاپ و بازیابی': 'Backup & restore',
  'انتقال به سرور دیگر': 'Migrate to another server', 'کارهای خطرناک': 'Danger zone', 'ریستارت پنل': 'Restart panel', 'بازیابی از فایل بکاپ': 'Restore from backup',
  'دانلود بکاپ': 'Download backup', 'شروع انتقال': 'Start migration', 'گرفتن گواهی': 'Obtain certificate', 'ساخت کلید': 'Generate key',
  'مسیریابی': 'Routing', 'خروجی‌ها': 'Outbounds', 'اینباندها': 'Inbounds', 'وارد کردن کانفیگ JSON': 'Import JSON config', 'بستن': 'Close',
  'نصب خودکار': 'Auto install', 'آپدیت': 'Update', 'ترمینال': 'Terminal', 'شروع نصب': 'Start install', 'سلامت و خطاها': 'Health & errors',
  'ترافیک امروز': 'Today', 'ترافیک ۱۴ روز': '14 days', 'ترافیک ۳۰ روز': '30 days', 'آخرین همگام‌سازی': 'Last sync', 'نسخه Xray': 'Xray version',
  'سرویس‌های نود': 'Node services', 'ترافیک روزانه': 'Daily traffic', 'تاریخچه فعالیت': 'Activity', 'زبان': 'Language',
  'اثرانگشت کلید میزبان (اختیاری، توصیه‌شده)': 'Host key fingerprint (optional, recommended)',
  'اطلاعات ورود رمزنگاری‌شده ذخیره می‌شود. اگر اثرانگشت را از کنسول ارائه‌دهنده (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) وارد کنید، اتصال اول فقط با همان سرور برقرار می‌شود؛ در غیر این صورت کلید میزبان در اولین اتصال ثبت و در اتصال‌های بعدی بررسی می‌شود.': 'Credentials are stored encrypted. If you enter the fingerprint from the provider console (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub), the first connection only succeeds with that exact server; otherwise the host key is recorded on first connection and checked afterwards.',
  'اطلاعات ورود SSH این نود از پنل حذف شود؟ (کلید را از authorized_keys سرور نود هم حذف کنید)': 'Delete this node\'s SSH credentials from the panel? (Also remove the key from authorized_keys on the node.)',
  'اطلاعات SSH حذف شد': 'SSH credentials deleted', 'حذف اطلاعات SSH': 'Delete SSH credentials',
  'گواهی TLS': 'TLS certificate', 'گواهی معتبر Let’s Encrypt برای دامنه هر نود': 'Valid Let’s Encrypt certificate per node domain', 'خودامضا + pinSHA256': 'Self-signed + pinSHA256',
  'دامنه از SNI یا آدرس هاست Hysteria2 هر نود خوانده می‌شود و پورت 80 نود باید آزاد باشد. با همه کلاینت‌ها از جمله V2Box سازگار است.': 'The domain comes from the SNI or address of each node\'s Hysteria2 host and port 80 must be free on the node. Works with every client, including V2Box.',
  'کلاینت‌هایی که pinSHA256 یا اتصال ناامن را پشتیبانی نمی‌کنند (مثل V2Box) وصل نمی‌شوند.': 'Clients without pinSHA256 or insecure support (such as V2Box) cannot connect.',
  'دامنه گواهی (SNI)': 'Certificate domain (SNI)', 'خالی = آدرس هاست اگر دامنه باشد': 'Empty = host address if it is a domain',
  'ناموفق': 'Failed', 'PPTP امن نیست: احراز هویت MS-CHAPv2 و رمزنگاری MPPE شکسته شده‌اند و ترافیک قابل شنود است. فقط برای دستگاه‌های قدیمی که پروتکل دیگری ندارند فعال کنید؛ برای کاربران عادی IKEv2، WireGuard یا Xray را انتخاب کنید.': 'PPTP is not secure: MS-CHAPv2 authentication and MPPE encryption are broken and traffic can be read. Enable it only for old devices that have nothing else; give normal users IKEv2, WireGuard or Xray.', 'آخرین خطای نصب': 'Last install error', 'کلید SSH پنل (پیشنهادی)': 'Panel SSH key (recommended)', 'اثرانگشت کلید میزبان (الزامی)': 'Host key fingerprint (required)', 'ثبت‌شده': 'Pinned',
  'این خط را یک بار در /root/.ssh/authorized_keys سرور نود قرار دهید (فقط از IP پنل قابل استفاده است):': 'Put this line once in the node\'s /root/.ssh/authorized_keys (usable only from the panel\'s IP):',
  'بدون اثرانگشت، اولین کلید میزبان را بپذیر (توصیه نمی‌شود)': 'Without a fingerprint, trust the first host key (not recommended)',
  'کلید پنل روی نود اضافه و رمز/کلید فعلی از پنل حذف می‌شود': 'Adds the panel key on the node and forgets the stored password/key', 'جایگزینی با کلید پنل': 'Switch to the panel key', 'حذف کلید پنل از نود': 'Remove the panel key from the node',
  'کلید SSH پنل': 'Panel SSH key', 'تعویض کلید SSH پنل': 'Rotate panel SSH key', 'کلید جدید روی همه نودهایی که با کلید پنل مدیریت می‌شوند جایگزین می‌شود.': 'The new key replaces the old one on every node managed with the panel key.',
  'آپدیت از طریق ایجنت': 'Update via agent', 'آپدیت نود از طریق ایجنت': 'Node update via agent', 'در حال اجرا…': 'Running…', 'پایان یافت': 'Finished', 'وضعیت': 'Status',
  'آپدیت با فایل منتشرشده و checksum از طریق ایجنت، بدون نیاز به SSH': 'Update with the published, checksum-pinned updater through the agent — no SSH needed',
  'نود از طریق ایجنت (بدون SSH) به نسخه پنل آپدیت شود؟ در صورت خطا خودکار به نسخه قبل برمی‌گردد.': 'Update the node to the panel\'s version through the agent (no SSH)? It rolls back automatically on failure.',
  'گواهی mTLS تا': 'mTLS certificate until', 'تعویض گواهی': 'Rotate certificate', 'ابطال گواهی': 'Revoke certificate',
  'کلید و گواهی mTLS نود را بدون قطعی عوض می‌کند (خودکار ۶۰ روز پیش از انقضا)': 'Replaces the node\'s mTLS key and certificate without downtime (automatic 60 days before expiry)',
  'گواهی نود تعویض شد': 'Node certificate rotated', 'گواهی نود باطل شد': 'Node certificate revoked',
  'گواهی این نود باطل شود؟ پنل تا ثبت دوباره نود با «دستور نصب» با آن ارتباط برقرار نمی‌کند.': 'Revoke this node\'s certificate? The panel will not talk to it until it is enrolled again with the install command.',
  'محدودیت سرعت کاربر در چند نود': 'User speed limit across nodes', 'مستقل در هر نود': 'Independent on each node', 'مجموع مشترک بین نودها': 'Shared total across nodes',
  '«مجموع مشترک»: سقف سرعت بین نودهایی که کاربر هم‌زمان به آن‌ها وصل است تقسیم می‌شود.': '"Shared total": the limit is split across the nodes the user is connected to at the same time.',
  'در حالت گواهی معتبر (ACME)، نود برای این دامنه گواهی Let’s Encrypt می‌گیرد؛ DNS آن باید به همین نود اشاره کند.': 'In valid-certificate (ACME) mode the node obtains a Let’s Encrypt certificate for this domain; its DNS must point to this node.'
}

/** Translate: Persian text is the key; English falls back to the key. */
export function t(fa) {
  return lang.value === 'en' ? en[fa] || fa : fa
}

export const statusLabel = (s) => t({ active: 'فعال', limited: 'محدود شده', expired: 'منقضی', on_hold: 'در انتظار فعال‌سازی', disabled: 'غیرفعال' }[s] || s)
