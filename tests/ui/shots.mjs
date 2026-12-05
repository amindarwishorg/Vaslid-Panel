// Screenshots of every panel page (desktop 1400x900 and mobile 390x844),
// fa/en, light/dark: tests/ui/shots.mjs OUTDIR [prefix]
import { chromium } from '@playwright/test'
import { BASE_URL, STATE } from './playwright.config.js'
const out = process.argv[2], prefix = process.argv[3] || 'shot'
const routes = ['', 'users', 'hosts', 'groups', 'nodes', 'cores', 'app', 'settings']
const browser = await chromium.launch()
for (const [vp, size] of [['desktop', { width: 1400, height: 900 }], ['mobile', { width: 390, height: 844 }]]) {
  for (const scheme of ['light', 'dark']) {
    const ctx = await browser.newContext({ storageState: STATE, viewport: size, colorScheme: scheme })
    const page = await ctx.newPage()
    for (const lang of ['fa', 'en']) {
      await page.goto(BASE_URL)
      await page.evaluate((l) => localStorage.setItem('vsl_lang', l), lang)
      await page.reload()
      for (const r of routes) {
        await page.goto(BASE_URL + '#/' + r)
        await page.waitForLoadState('networkidle')
        await page.waitForTimeout(400)
        await page.screenshot({ path: `${out}/${prefix}-${r || 'dashboard'}-${vp}-${lang}-${scheme}.png`, fullPage: vp === 'mobile' })
      }
    }
    await ctx.close()
  }
}
await browser.close()
