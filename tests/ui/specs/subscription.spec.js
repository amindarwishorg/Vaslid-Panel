// v1.0.1 subscription page: mobile/desktop, fa/en (RTL/LTR), light/dark,
// no horizontal scroll, honest security labels, local QR, copy, security
// headers. Screenshots go to tests/ui/screenshots (docs).
import fs from 'node:fs'
import { test, expect, uid, Api } from '../helpers.js'

const SHOTS = new URL('../screenshots/', import.meta.url).pathname
let fx
test.beforeAll(async () => {
  fs.mkdirSync(SHOTS, { recursive: true })
  const api = await Api.open()
  const id = uid()
  const node = await api.createNode('sub-' + id, `sub-${id}.example.com`)
  const xr = await api.createCore('xray', 'sub-xr-' + id, { rules: [] })
  const ib = await api.createInbound(xr.id, { tag: 'sub-vl-' + id, protocol: 'vless', transport: 'ws', security: 'none', port: 30000 + Math.floor(Math.random() * 20000), path: '/ws' })
  const wg = await api.createCore('wireguard', 'sub-wg-' + id, { port: 30000 + Math.floor(Math.random() * 20000), mtu: 1420 })
  for (const c of [xr, wg]) await api.put(`/cores/${c.id}/nodes`, { node_ids: [node.id] })
  await api.createHost({ remark: 'Vaslid VLESS', address: `sub-${id}.example.com`, protocol: 'vless', core_id: xr.id, inbound_id: ib.id, node_id: node.id, public: true })
  await api.createHost({ remark: 'Vaslid WireGuard', address: `sub-${id}.example.com`, protocol: 'wireguard', core_id: wg.id, node_id: node.id, public: true })
  const user = await api.createUser({ username: 'subuser' + id, gb: 50, speed: 20, devices: 3, expire_at: Math.floor(Date.now() / 1000) + 30 * 86400 })
  const sub = await api.get(`/users/${user.id}/subscription`)
  fx = { id, user, url: new URL(sub.sub_url).pathname }
  await api.dispose()
})

for (const [device, vp] of [['mobile', { width: 390, height: 844 }], ['desktop', { width: 1280, height: 900 }]]) {
  for (const lang of ['fa', 'en']) {
    for (const scheme of ['light', 'dark']) {
      test(`SUB ${device} ${lang} ${scheme}: renders the user's real data without horizontal scroll`, async ({ browser }) => {
        const ctx = await browser.newContext({ viewport: vp, colorScheme: scheme, reducedMotion: 'reduce', locale: lang === 'en' ? 'en-US' : 'fa-IR',
          extraHTTPHeaders: { 'Accept-Language': lang === 'en' ? 'en-US,en;q=0.9' : 'fa-IR,fa;q=0.9' }, isMobile: device === 'mobile', hasTouch: device === 'mobile' })
        const page = await ctx.newPage()
        const resp = await page.goto(fx.url)
        expect(resp.status()).toBe(200)
        const h = resp.headers()
        expect(h['content-security-policy']).toContain("connect-src 'none'")
        expect(h['referrer-policy']).toBe('no-referrer')
        expect(h['cache-control']).toBe('no-store')
        await expect(page.locator('html')).toHaveAttribute('dir', lang === 'en' ? 'ltr' : 'rtl')
        await expect(page.getByText('subuser' + fx.id).first()).toBeVisible()
        // the user's configs, in collapsible sections: open them like a user
        await expect(page.locator('details.grp')).toHaveCount(2)
        for (const s of await page.locator('details.grp > summary').all()) await s.click()
        await expect(page.getByText('Vaslid VLESS').first()).toBeVisible()
        await expect(page.getByText('Vaslid WireGuard').first()).toBeVisible()
        // honest security labels: a ws link without TLS says so
        await expect(page.locator('.sec-bad').first()).toBeVisible()
        await expect(page.locator('.sec-ok').first()).toBeVisible() // WireGuard encryption
        // QR codes are inline SVG (no external generator)
        const ext = await page.evaluate(() => [...document.querySelectorAll('img,script,link')].map((e) => e.src || e.href).filter((u) => u && !u.startsWith(location.origin) && !u.startsWith('data:')))
        expect(ext, 'no external resources').toEqual([])
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
        expect(overflow, 'horizontal scroll').toBeLessThanOrEqual(0)
        await page.screenshot({ path: `${SHOTS}subscription-${device}-${lang}-${scheme}.png`, fullPage: true })
        await ctx.close()
      })
    }
  }
}

test('SUB copy link puts the subscription URL on the clipboard', async ({ browser }) => {
  const ctx = await browser.newContext({ permissions: ['clipboard-read', 'clipboard-write'] })
  const page = await ctx.newPage()
  await page.goto(fx.url)
  await page.locator('[data-copy="sub-url"]').click()
  const clip = await page.evaluate(() => navigator.clipboard.readText())
  expect(clip.endsWith(fx.url) && /^https:\/\//.test(clip)).toBe(true)
  // v1.3.0: the app card's copy button copies the 6-character login code
  const code = page.locator('[data-copy="app-code"]')
  if (await code.count()) {
    await code.click()
    expect(await page.evaluate(() => navigator.clipboard.readText())).toMatch(/^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{6}$/)
  }
  await ctx.close()
})
