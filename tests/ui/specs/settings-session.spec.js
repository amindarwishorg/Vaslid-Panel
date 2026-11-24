// Settings page, header (UI-01), logout, and the reload/deep-link session bug.
import { test, expect, open, uid, isApi, Api } from '../helpers.js'
import { request } from '@playwright/test'
import { BASE_URL } from '../playwright.config.js'

test('SET settings page loads; saving a harmless setting (server name) persists', async ({ page, api }) => {
  const r = page.waitForResponse(isApi('/api/settings'))
  await open(page, '#/settings')
  const st = await (await r).json()
  for (const s of ['security', 'address', 'apikeys', 'backup', 'migrate', 'danger']) await expect(page.getByTestId('settings-sec-' + s)).toBeVisible()
  await expect(page.getByTestId('settings-version')).toHaveText(st.version.startsWith('v') ? st.version : 'v' + st.version)
  await expect(page.getByRole('heading', { name: 'تغییر رمز عبور' })).toBeVisible()

  const original = st.settings.server_name || ''
  const value = 'uitest-' + uid()
  try {
    await page.getByTestId('settings-sec-address').click()
    await expect(page.getByTestId('set-server-name')).toHaveValue(original)
    await page.getByTestId('set-server-name').fill(value)
    await page.getByTestId('set-address-save').click()
    await expect(page.getByTestId('toast').filter({ hasText: 'تنظیمات ذخیره شد' })).toBeVisible()
    expect((await api.get('/settings')).settings.server_name).toBe(value)
    // reload the SPA: the saved value is shown again
    await open(page, '#/settings', '/api/settings')
    await page.getByTestId('settings-sec-address').click()
    await expect(page.getByTestId('set-server-name')).toHaveValue(value)
  } finally {
    await api.put('/settings', { server_name: original })
  }
})

test('UI-01 header: username and a ticking Jalali clock', async ({ page }) => {
  await open(page, '#/')
  await expect(page.getByTestId('header-user')).toHaveText(process.env.VASLID_USER || 'admin')
  const clock = page.getByTestId('header-clock')
  await expect(clock).toHaveText(/^[۰-۹]{4}\/[۰-۹]{2}\/[۰-۹]{2} [۰-۹]{2}:[۰-۹]{2}:[۰-۹]{2}$/)
  const t0 = await clock.textContent()
  await expect(clock).not.toHaveText(t0, { timeout: 2500 })
})

test('unauthenticated visitors are sent to the login page', async ({ browser }) => {
  const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } })
  const page = await ctx.newPage()
  await page.goto(BASE_URL + '#/users')
  await expect(page).toHaveURL(/#\/login\?r=\/users/)
  await expect(page.locator('input[autocomplete=username]')).toBeVisible()
  await ctx.close()
})

test('UI-01 logout ends the session (separate session)', async ({ browser }) => {
  // a second session, so the shared one stays valid (one login of the 10/10 min budget)
  const rc = await request.newContext({ baseURL: BASE_URL })
  const login = await rc.post('api/auth/login', { data: { username: process.env.VASLID_USER || 'admin', password: process.env.VASLID_PASSWORD || 'Test-Pass-123' } })
  expect(login.status()).toBe(200)
  const state = await rc.storageState()
  const ctx = await browser.newContext({ storageState: state })
  const page = await ctx.newPage()
  await open(page, '#/users')
  await page.getByTestId('logout').click()
  await expect(page).toHaveURL(/#\/login/)
  const me = await rc.get('api/auth/me')
  expect(me.status()).toBe(401)
  await rc.dispose(); await ctx.close()
  // the shared session is untouched
  const api = await Api.open(); await api.dispose()
})

test('BUG: reloading a protected page with a valid session shows the login page', async ({ page }) => {
  // Known bug, reported: router.beforeEach (router.js) runs before App.vue
  // has loaded the session, so a reload / bookmark of e.g. #/users redirects
  // to #/login although /api/auth/me succeeds. Marked as an expected failure:
  // when the bug is fixed this test passes and Playwright reports it, so the
  // marker (and the workaround in helpers.open) can be removed.
  test.fail()
  await page.goto('./#/users')
  await expect(page.getByTestId('users-table')).toBeVisible({ timeout: 5000 })
})
