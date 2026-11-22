const { chromium } = require('playwright');
(async () => {
  const b = await chromium.launch();
  const errors = [];
  const ctx = await b.newContext({ viewport: { width: 1400, height: 900 } });
  const p = await ctx.newPage();
  p.on('console', (m) => { if (m.type() === 'error') errors.push('console: ' + m.text()); });
  p.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
  const base = process.env.VASLID_URL || 'http://127.0.0.1:18080/';
  const shot = async (n) => p.screenshot({ path: `${process.env.OUT || '.'}/${n}.png`, fullPage: false });
  await p.goto(base);
  await p.waitForSelector('input[autocomplete=username]');
  await p.fill('input[autocomplete=username]', 'admin');
  await p.fill('input[type=password]', process.env.VASLID_PASSWORD || 'Test-Pass-123');
  await p.click('button.primary');
  await p.waitForSelector('text=تعداد کل کاربران', { timeout: 10000 });
  await shot('01-dashboard');
  // node
  await p.goto(base + '#/nodes'); await p.click('text=افزودن نود جدید');
  const inputs = p.locator('.modal input');
  await inputs.nth(0).fill('germany'); await inputs.nth(1).fill('127.0.0.1');
  await p.click('.modal .primary'); await p.waitForTimeout(800); await shot('02-nodes');
  await p.click('text=دستور نصب'); await p.waitForTimeout(500); await shot('03-install'); await p.click('.modal-h button');
  // wireguard core
  await p.goto(base + '#/cores'); await p.click('button.card:has-text("WireGuard")');
  await p.click('text=افزودن هسته'); await p.locator('.modal input').nth(0).fill('wg-germany');
  await p.click('.modal button.primary'); await p.waitForTimeout(800);
  await p.locator('label.chip:has-text("germany") input').check(); await p.waitForTimeout(800);
  await shot('04-cores');
  // xray core with reality inbound
  await p.click('button.card:has-text("Xray")'); await p.click('text=افزودن هسته Xray جدید');
  await p.locator('.modal input').nth(0).fill('xray-germany'); await p.click('.modal button.primary:has-text("ساخت هسته")'); await p.waitForTimeout(800);
  await p.click('text=ساخت اینباند');
  await p.click('.chip:has-text("REALITY")');
  const f = p.locator('form.form').last();
  await f.locator('input').nth(0).fill('de-reality'); await f.locator('input').nth(1).fill('443');
  await f.locator('input').nth(2).fill('www.speedtest.net');
  await p.click('text=ساخت کلید'); await p.waitForTimeout(500);
  await p.click('text=افزودن به هسته'); await p.waitForTimeout(800);
  await shot('05-xray');
  // host
  await p.goto(base + '#/hosts'); await p.click('text=افزودن هاست جدید');
  const m = p.locator('.modal');
  await m.locator('input').nth(0).fill('xray-germany-host'); await m.locator('input').nth(1).fill('de.example.com');
  await m.locator('select').nth(1).selectOption({ index: 1 });
  await m.locator('button.primary').click(); await p.waitForTimeout(800); await shot('06-hosts');
  // group
  await p.goto(base + '#/groups'); await p.click('text=افزودن گروه جدید');
  await p.locator('.modal input').nth(0).fill('VIP'); await p.click('.modal .chip:has-text("VLESS")');
  await p.click('.modal button.primary'); await p.waitForTimeout(800); await shot('07-groups');
  // users
  await p.goto(base + '#/users'); await p.click('text=ساخت کاربر جدید');
  const um = p.locator('.modal');
  await um.locator('input').nth(0).fill('sara_1'); await um.locator('input').nth(1).fill('10');
  await um.locator('.chip:has-text("VIP")').click();
  await um.locator('button.primary').click(); await p.waitForTimeout(800);
  await p.click('text=ساخت گروهی کاربر'); const bm = p.locator('.modal');
  await bm.locator('input').nth(0).fill('shop'); await bm.locator('input').nth(1).fill('5'); await bm.locator('input').nth(2).fill('100');
  await bm.locator('button.primary').click(); await p.waitForTimeout(800); await p.click('.modal-h button');
  await p.waitForTimeout(500); await shot('08-users');
  await p.click('td:has-text("sara_1")'); await p.waitForTimeout(600); await shot('09-user-detail');
  await p.click('.modal-f button:has-text("لینک‌ها")'); await p.waitForTimeout(800); await shot('10-user-links');
  const linkText = await p.locator('code.box').nth(1).textContent().catch(() => '');
  await p.click('.modal-h button');
  // settings
  await p.goto(base + '#/settings'); await p.waitForTimeout(500); await shot('11-settings');
  await p.click('text=آدرس پنل و لینک اشتراک'); await p.waitForTimeout(400); await shot('12-settings-address');
  // mobile
  const mp = await (await b.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, storageState: await ctx.storageState() })).newPage();
  mp.on('pageerror', (e) => errors.push('mobile pageerror: ' + e.message));
  await mp.goto(base + '#/users'); await mp.waitForTimeout(1200); await mp.screenshot({ path: '' + (process.env.OUT || '.') + '/13-mobile-users.png' });
  const overflow = await mp.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
  await mp.goto(base + '#/'); await mp.waitForTimeout(1200); await mp.screenshot({ path: '' + (process.env.OUT || '.') + '/14-mobile-dash.png' });
  const overflow2 = await mp.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
  // english
  await p.goto(base + '#/'); await p.click('button:has-text("English")'); await p.waitForTimeout(500); await shot('15-en');
  const dir = await p.evaluate(() => document.documentElement.dir);
  console.log(JSON.stringify({ errors, overflowUsers: overflow, overflowDash: overflow2, dir, link: (linkText || '').slice(0, 60) }, null, 1));
  await b.close();
})().catch((e) => { console.error('FAILED', e.message); process.exit(1); });
