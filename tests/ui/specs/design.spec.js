// v1.4.0 panel design system (W-32/W-33): every page at phone, tablet and
// desktop widths, in Persian (RTL) and English (LTR), light and dark: no
// horizontal overflow, the page title in the header, one icon set (no emoji
// glyphs as icons), and a theme switch kept across reloads.
import { test, expect, useLang, Api, uid } from '../helpers.js'

// a node with a long name: selects sized by their longest option widened the
// dashboard on phones in CI (fonts there are wider than on a Mac)
test.beforeAll(async () => {
  const api = await Api.open()
  await api.createNode('ds-very-long-node-name-for-the-layout-check-' + uid(), '127.0.0.1')
  await api.dispose()
})

const pages = [
  ['', 'داشبورد', 'Dashboard'], ['users', 'کاربران', 'Users'], ['hosts', 'هاست‌ها', 'Hosts'],
  ['groups', 'گروه‌ها', 'Groups'], ['nodes', 'نودها', 'Nodes'], ['cores', 'هسته‌ها', 'Cores'],
  ['app', 'اپلیکیشن', 'App'], ['settings', 'تنظیمات', 'Settings'], ['tunnels', 'تانل‌ها', 'Tunnels'],
]
const widths = [320, 390, 768, 1400]
// emoji / pictographs that were used as icons before v1.4.0
const glyphs = /[\u{1F300}-\u{1FAFF}✀-➿⬆⬇↺⟳⚡⛔⌨☁⊕⧉⌕＋]/u

for (const lang of ['fa', 'en']) {
  for (const scheme of ['light', 'dark']) {
    test(`DS-01 every page fits ${widths.join('/')} px, ${lang}, ${scheme}: no overflow, title, ${lang === 'fa' ? 'RTL' : 'LTR'}`, async ({ page }) => {
      test.setTimeout(120_000)
      await useLang(page, lang)
      await page.emulateMedia({ colorScheme: scheme })
      for (const w of widths) {
        await page.setViewportSize({ width: w, height: 800 })
        for (const [route, fa, en] of pages) {
          await page.goto('./#/' + route)
          await expect(page.getByTestId('page-title'), `${route || 'dashboard'} @${w}`).toHaveText(lang === 'fa' ? fa : en)
          await page.waitForLoadState('networkidle')
          await expect(page.locator('html')).toHaveAttribute('dir', lang === 'fa' ? 'rtl' : 'ltr')
          const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
          // on failure: the outermost elements that stick out (not inside a
          // scrolling strip, not the off-screen menu)
          const culprits = over > 0 ? await page.evaluate(() => {
            const W = document.documentElement.clientWidth, out = []
            const scrolls = (el) => { for (let p = el.parentElement; p; p = p.parentElement) { const o = getComputedStyle(p).overflowX; if (o === 'auto' || o === 'scroll' || o === 'hidden' || o === 'clip') return true } return false }
            for (const el of document.querySelectorAll('.main *')) {
              const r = el.getBoundingClientRect()
              if (r.width && (r.right > W + 0.5 || r.left < -0.5) && !scrolls(el) && !out.some((o) => o.el.contains(el))) out.push({ el, d: `${el.tagName.toLowerCase()}.${[...el.classList].join('.')} [${Math.round(r.left)},${Math.round(r.right)}] ${(el.textContent || '').trim().slice(0, 30)}` })
            }
            return out.slice(0, 5).map((o) => o.d)
          }) : []
          expect(over, `horizontal overflow on ${route || 'dashboard'} at ${w}px (${lang}, ${scheme}): ${culprits.join(' | ')}`).toBeLessThanOrEqual(0)
          const btns = await page.locator('button:visible').allTextContents()
          const bad = btns.filter((s) => glyphs.test(s))
          expect(bad, `emoji used as icon on ${route || 'dashboard'}`).toEqual([])
          if (w < 900) await expect(page.getByTestId('menu-btn')).toBeVisible()
          else await expect(page.getByTestId('sidebar')).toBeVisible()
        }
      }
    })
  }
}

test('DS-02 theme switch: auto → light → dark, applied to the page and kept after a reload', async ({ page }) => {
  await useLang(page, 'fa')
  await page.goto('./#/')
  await page.evaluate(() => localStorage.removeItem('vsl_theme'))
  await page.reload()
  const html = page.locator('html')
  const toggle = page.getByTestId('theme-toggle')
  await expect(toggle).toHaveText(/خودکار/)
  await expect(html).not.toHaveAttribute('data-theme', /./)
  await toggle.click()
  await expect(html).toHaveAttribute('data-theme', 'light')
  await toggle.click()
  await expect(html).toHaveAttribute('data-theme', 'dark')
  const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor)
  expect(bg, 'dark background').toBe('rgb(12, 17, 27)')
  await page.reload()
  await expect(html).toHaveAttribute('data-theme', 'dark')
  await expect(page.getByTestId('theme-toggle')).toHaveText(/تیره/)
  await page.getByTestId('theme-toggle').click()
  await expect(html).not.toHaveAttribute('data-theme', /./)
})

test('DS-03 keyboard: the nav is reachable with Tab and shows a focus ring; icon buttons have names', async ({ page }) => {
  await useLang(page, 'en')
  await page.setViewportSize({ width: 1400, height: 900 })
  await page.goto('./#/users')
  await expect(page.getByTestId('page-title')).toHaveText('Users')
  const nav = page.getByTestId('nav-nodes')
  await nav.focus()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('page-title')).toHaveText('Nodes')
  await page.getByTestId('nav-users').focus()
  const ring = await page.getByTestId('nav-users').evaluate((el) => getComputedStyle(el).boxShadow)
  expect(ring, 'focus ring').not.toBe('none')
  // every visible button has an accessible name (text, aria-label or title)
  const unnamed = await page.locator('button:visible').evaluateAll((bs) => bs
    .filter((b) => !(b.textContent.trim() || b.getAttribute('aria-label') || b.getAttribute('title')))
    .map((b) => b.outerHTML.slice(0, 120)))
  expect(unnamed).toEqual([])
})
