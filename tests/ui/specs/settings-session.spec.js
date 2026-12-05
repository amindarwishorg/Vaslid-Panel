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

test('W-24 "allow insecure Xray configurations": off by default, saved and shown again', async ({ page, api }) => {
  const before = (await api.get('/settings')).settings.app_allow_insecure || '0'
  try {
    await open(page, '#/settings', '/api/settings')
    await page.getByTestId('settings-sec-address').click()
    await expect(page.getByTestId('set-app-insecure')).toHaveValue(before)
    await page.getByTestId('set-app-insecure').selectOption('1')
    await page.getByTestId('set-address-save').click()
    await expect(page.getByTestId('toast').filter({ hasText: 'تنظیمات ذخیره شد' })).toBeVisible()
    expect((await api.get('/settings')).settings.app_allow_insecure).toBe('1')
    await open(page, '#/settings', '/api/settings')
    await page.getByTestId('settings-sec-address').click()
    await expect(page.getByTestId('set-app-insecure')).toHaveValue('1')
    // the API refuses anything but 0/1
    await expect(api.put('/settings', { app_allow_insecure: 'yes' })).rejects.toThrow(/→ 400/)
  } finally {
    await api.put('/settings', { app_allow_insecure: before })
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

test('reloading or opening a protected page in a new tab keeps a valid session (v1.0.1 fix)', async ({ page, context }) => {
  // Regression: router.beforeEach ran before the session check, so a reload
  // or bookmark of e.g. #/users showed the login page with a valid session.
  for (const [hash, id] of [['#/users', 'users-table'], ['#/hosts', 'host-add'], ['#/groups', 'group-add'], ['#/settings', 'settings-sec-security']]) {
    await page.goto('./' + hash)
    await expect(page.getByTestId(id)).toBeVisible({ timeout: 8000 })
    await page.reload()
    await expect(page.getByTestId(id)).toBeVisible({ timeout: 8000 })
    await expect(page).not.toHaveURL(/#\/login/)
  }
  const tab = await context.newPage()
  await tab.goto('./#/nodes')
  await expect(tab.getByTestId('header-user')).toBeVisible()
  await expect(tab).not.toHaveURL(/#\/login/)
  await tab.close()
})

test('the language choice survives a reload and switches RTL/LTR', async ({ page }) => {
  await page.goto('./#/users')
  await expect(page.locator('html')).toHaveAttribute('dir', 'rtl')
  await page.evaluate(() => localStorage.setItem('vsl_lang', 'en'))
  await page.reload()
  await expect(page.locator('html')).toHaveAttribute('dir', 'ltr')
  await expect(page.locator('html')).toHaveAttribute('lang', 'en')
  await expect(page.getByTestId('nav-dashboard')).toContainText('Dashboard')
  await page.evaluate(() => localStorage.setItem('vsl_lang', 'fa'))
  await page.reload()
  await expect(page.locator('html')).toHaveAttribute('dir', 'rtl')
})

test('v1.3.0 §19 Hetzner token card: not configured, owner input, never shown; GET /api/settings has no secrets', async ({ page, api }) => {
  await open(page, '#/settings')
  await page.getByTestId('settings-sec-security').click()
  const card = page.getByTestId('hetzner-card')
  await expect(card).toBeVisible()
  const st = await api.get('/settings/hetzner')
  expect(st.configured).toBe(false)
  await expect(page.getByTestId('hetzner-token')).toHaveAttribute('type', 'password')
  await expect(page.getByTestId('hetzner-save')).toBeDisabled()
  // owner-only controls render for the owner (they checked a field the API
  // never sends, session.admin.owner, before v1.3.0)
  await expect(page.getByTestId('panel-key-rotate')).toBeVisible()
  const all = await api.get('/settings')
  const raw = JSON.stringify(all)
  for (const k of ['hetzner_token', 'app_code_key', 'panel_ssh_key', 'vsb1:']) expect(raw).not.toContain(k)
})
