const { chromium, devices } = require('playwright');
(async () => {
  const b = await chromium.launch(); const ctx = await b.newContext({ ...devices['iPhone 13'] }); const p = await ctx.newPage();
  const errs = []; p.on('pageerror', (e) => errs.push(e.message));
  const base = process.env.VASLID_URL || 'http://127.0.0.1:18080/';
  await p.goto(base); await p.fill('input[autocomplete=username]', 'admin'); await p.fill('input[type=password]', process.env.VASLID_PASSWORD || 'Test-Pass-123'); await p.click('button.primary');
  await p.waitForSelector('text=تعداد کل کاربران');
  const res = {};
  for (const [name, path] of [['dash', '#/'], ['users', '#/users'], ['nodes', '#/nodes'], ['cores', '#/cores'], ['hosts', '#/hosts'], ['settings', '#/settings']]) {
    await p.goto(base + path); await p.waitForTimeout(1200);
    res[name] = await p.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    await p.screenshot({ path: `m-${name}.png` });
  }
  await p.goto(base + '#/users'); await p.waitForTimeout(800); await p.click('td:has-text("sara_1")'); await p.waitForTimeout(800); await p.screenshot({ path: 'm-user.png' });
  console.log(JSON.stringify({ overflowPx: res, errs }));
  await b.close();
})();
