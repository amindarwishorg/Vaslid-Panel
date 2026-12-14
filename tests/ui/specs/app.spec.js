// v1.3.0: Vaslid app management. The user popup's App panel (code hidden
// until revealed, custom code, limits, counters) and the App page (overview,
// settings, releases, events). APK parsing and downloads are covered by
// internal/api TestAppDownloadTicketsAndLimit; the app itself by
// android/engine and the emulator runs (docs/test-evidence.md).
import { test, expect, open, confirmDialog, uid, toFa } from '../helpers.js'

const rows = (page) => page.getByTestId('user-row')

async function openUserApp(page, name) {
  await open(page, '#/users', '/api/users')
  await page.getByTestId('users-search').fill(name)
  await rows(page).filter({ hasText: name }).first().click()
  await page.getByTestId('ud-app').click()
  await expect(page.getByTestId('user-app')).toBeVisible()
}

test('APP-01 user popup: the code stays hidden until revealed, a custom code is set, limits are saved', async ({ page, api }) => {
  const name = 'app_' + uid()
  const u = await api.createUser({ username: name })
  await openUserApp(page, name)
  // auto code (default on): masked, then revealed (equals the API's reveal)
  await expect(page.getByTestId('app-code')).toHaveText('••••••')
  await page.getByTestId('app-reveal').click()
  await expect(page.getByTestId('app-code')).not.toHaveText('••••••')
  const shown = (await page.getByTestId('app-code').textContent()).trim()
  expect(shown).toMatch(/^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{6}$/)
  expect((await api.get(`/users/${u.id}/app?reveal=1`)).access.code).toBe(shown)
  // a chosen code replaces it (lower case is accepted and normalised)
  const A = '23456789ABCDEFGHJKMNPQRSTUVWXYZ'
  const custom = Array.from({ length: 6 }, () => A[Math.floor(Math.random() * A.length)]).join('')
  await page.getByTestId('app-manual-code').fill(custom.toLowerCase())
  await page.getByTestId('app-new-code').click()
  await confirmDialog(page)
  await expect(page.getByTestId('app-code')).toHaveText(custom)
  // limits: -1 = panel default, explicit values are stored
  const f = page.getByTestId('user-app')
  await f.locator('label', { hasText: 'سقف دستگاه اپ' }).locator('input').fill('2')
  await f.locator('label', { hasText: 'سقف دانلود روزانه' }).locator('input').fill('0')
  await page.getByTestId('app-save').click()
  await expect(page.getByTestId('toast').last()).toBeVisible()
  const a = (await api.get(`/users/${u.id}/app`)).access
  expect(a.max_devices).toBe(2)
  expect(a.effective_max_devices).toBe(2)
  expect(a.download_limit).toBe(0)
  expect(a.code).toBeUndefined() // never without ?reveal=1
  // every reveal and change is in the audit log, never the code itself
  const audit = JSON.stringify(await api.get('/notifications'))
  expect(audit).toContain('app_code_reveal')
  expect(audit).not.toContain(custom)
})

test('APP-02 App page: overview counters, settings round trip, a non-APK upload is refused', async ({ page, api }) => {
  const before = await api.get('/app/settings')
  await open(page, '#/app', '/api/app/stats')
  await expect(page.getByTestId('app-mgmt')).toBeVisible()
  const st = await api.get('/app/stats')
  await expect(page.getByTestId('app-mgmt')).toContainText(toFa(st.users))
  await page.getByTestId('app-tab-settings').click()
  const per = page.locator('label', { hasText: 'دانلود روزانه هر کاربر' }).locator('input')
  await expect(per).toHaveValue(String(before.download_per_day))
  await per.fill(String(before.download_per_day + 3))
  await page.getByTestId('app-settings-save').click()
  await expect.poll(async () => (await api.get('/app/settings')).download_per_day).toBe(before.download_per_day + 3)
  expect((await api.get('/app/settings')).version).toBe(before.version + 1)
  await api.put('/app/settings', { ...(await api.get('/app/settings')), download_per_day: before.download_per_day })

  await page.getByTestId('app-tab-releases').click()
  await page.getByTestId('apk-file').setInputFiles({ name: 'not-an-apk.apk', mimeType: 'application/vnd.android.package-archive', buffer: Buffer.from('PK\x03\x04 definitely not an apk') })
  await page.getByTestId('apk-upload').click()
  await expect(page.getByTestId('toast').filter({ hasText: /.+/ }).last()).toHaveClass(/error/)
  expect((await api.get('/app/releases')).length).toBe(0)
})

test('APP-03 English UI: app page and user panel labels are translated', async ({ page, api }) => {
  await page.addInitScript(() => localStorage.setItem('vsl_lang', 'en'))
  await open(page, '#/app', '/api/app/stats')
  await expect(page.getByTestId('nav-app')).toHaveText(/App/)
  await expect(page.getByTestId('app-tab-releases')).toHaveText('Releases')
  await expect(page.getByTestId('app-mgmt')).not.toContainText(/[؀-ۿ]/)
  const name = 'appen_' + uid()
  await api.createUser({ username: name })
  await openUserApp(page, name)
  await expect(page.getByTestId('user-app')).toContainText('Login code')
  await expect(page.getByTestId('user-app')).not.toContainText(/[؀-ۿ]/)
})

test('APP-04 v1.6.0 app texts (preview, limit, reset), legal information, exit IP toggle', async ({ page, api }) => {
  await open(page, '#/app', '/api/app/stats')
  await page.getByTestId('app-tab-settings').click()
  const pv = page.getByTestId('texts-preview')
  await expect(pv.getByTestId('preview-button')).toHaveText('قطع اتصال') // the app's own text
  await page.getByTestId('text-fa-disconnect').fill('خاموش')
  await expect(pv.getByTestId('preview-button')).toHaveText('خاموش')
  await expect(page.getByTestId('text-fa-disconnect')).toHaveAttribute('maxlength', '24')
  await page.getByTestId('text-en-disconnect').fill('Stop')
  await page.getByTestId('exitip-show').click()
  await expect(pv).not.toContainText('203.0.113.7')
  await page.getByTestId('legal-operator-fa').fill('شرکت نمونه')
  await page.getByTestId('legal-privacy').fill('https://example.com/privacy')
  await page.getByTestId('app-settings-save').click()
  await expect.poll(async () => (await api.get('/app/settings')).texts?.disconnect?.en).toBe('Stop')
  let s = await api.get('/app/settings')
  expect(s).toMatchObject({ hide_exit_ip: true, legal: { operator_fa: 'شرکت نمونه', privacy_url: 'https://example.com/privacy' } })
  expect(Object.keys(s.texts)).toEqual(['disconnect'])
  // reset one text: gone from the saved settings
  await page.getByTestId('text-reset-disconnect').click()
  await expect(pv.getByTestId('preview-button')).toHaveText('قطع اتصال')
  await page.getByTestId('app-settings-save').click()
  await expect.poll(async () => Object.keys((await api.get('/app/settings')).texts || {}).length).toBe(0)
  await expect(page.getByTestId('text-reset-disconnect')).toHaveCount(0) // the form shows the saved state
  await page.waitForTimeout(300)
  // an invalid privacy link is refused with a message
  await page.getByTestId('legal-privacy').fill('http://example.com')
  await page.getByTestId('app-settings-save').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'https://' }).last()).toBeVisible()
  s = await api.get('/app/settings')
  await api.put('/app/settings', { ...s, hide_exit_ip: false, legal: {}, texts: {} })
})

test('APP-05 v1.8.0 legal (shortcut, names, links, items, preview, reset) and update/welcome dialog settings', async ({ page, api }) => {
  await open(page, '#/app', '/api/app/stats')
  await page.getByTestId('app-tab-settings').click()
  const pv = page.getByTestId('legal-preview')
  await page.getByTestId('legal-show').click() // hide the section
  await expect(page.getByTestId('legal-shortcut-show')).toBeVisible()
  await page.getByTestId('legal-shortcut-show').click() // and its shortcut
  await expect(pv).toContainText('فقط از منو')
  await page.getByTestId('legal-desc-fa').fill('توضیح نمونه')
  await page.getByTestId('legal-licenses-fa').fill('مجوزهای نرم‌افزار')
  await expect(pv).toContainText('توضیح نمونه')
  await expect(pv).toContainText('مجوزهای نرم‌افزار')
  await page.getByTestId('legal-link-add').click()
  await page.getByTestId('legal-link-url-0').fill('https://example.com/rules')
  await page.getByTestId('legal-links').locator('input').first().fill('قوانین')
  await expect(pv).toContainText('قوانین')
  await page.getByTestId('legal-on-notice').uncheck()
  // the update dialog: "can be closed" is its own switch; welcome has no reset
  await expect(page.getByTestId('popup-reset-welcome')).toHaveCount(0)
  await page.getByTestId('popup-on-update').click()
  await page.getByTestId('popup-update-dismiss').click() // on by default: now off
  await page.getByTestId('app-settings-save').click()
  // not closable without a published APK: refused with a message, nothing saved
  await expect(page.getByTestId('toast').filter({ hasText: 'APK' }).last()).toBeVisible()
  await page.getByTestId('popup-update-dismiss').click()
  await page.getByTestId('app-settings-save').click()
  await expect.poll(async () => (await api.get('/app/settings')).legal?.hide_shortcut).toBe(true)
  const s = await api.get('/app/settings')
  expect(s.legal).toMatchObject({ hidden: true, desc_fa: 'توضیح نمونه', licenses_label_fa: 'مجوزهای نرم‌افزار', off: ['notice'],
    links: [{ label_fa: 'قوانین', url: 'https://example.com/rules' }] })
  expect(s.popups.update).toMatchObject({ enabled: true, allow_dismiss: true })
  // reset puts every legal option back
  await page.getByTestId('legal-reset').click()
  await expect(pv).not.toContainText('توضیح نمونه')
  await api.put('/app/settings', { ...s, legal: {}, popups: { ...s.popups, update: { ...s.popups.update, enabled: false } } })
})

test('APP-06 v1.8.0 text registry: every area, placeholders kept, fixed warnings not offered', async ({ page, api }) => {
  await open(page, '#/app', '/api/app/stats')
  await page.getByTestId('app-tab-settings').click()
  const texts = page.getByTestId('app-texts')
  await texts.getByRole('button', { name: 'حساب', exact: true }).click()
  await page.getByTestId('text-fa-days_left').fill('روز مانده')
  await expect(page.getByTestId('text-holders-days_left')).toBeVisible()
  await page.getByTestId('app-settings-save').click()
  await expect(page.getByTestId('toast').filter({ hasText: '{1}' }).last()).toBeVisible()
  await page.getByTestId('text-fa-days_left').fill('{1} روز باقی')
  await expect(page.getByTestId('text-holders-days_left')).toHaveCount(0)
  await texts.getByRole('button', { name: 'اتصال', exact: true }).click()
  await page.getByTestId('text-fa-kill_switch_note').fill('برای راهنما با پشتیبانی تماس بگیرید')
  await expect(page.getByTestId('text-fa-kill_switch_desc')).toHaveCount(0)
  await texts.getByRole('button', { name: 'ورود', exact: true }).click()
  await expect(page.getByTestId('text-fa-login_title')).toBeVisible()
  await expect(page.getByTestId('text-fa-login_privacy')).toHaveCount(0)
  await page.getByTestId('app-settings-save').click()
  await expect.poll(async () => (await api.get('/app/settings')).texts?.days_left?.fa).toBe('{1} روز باقی')
  const s = await api.get('/app/settings')
  expect(s.texts.kill_switch_note.fa).toBe('برای راهنما با پشتیبانی تماس بگیرید')
  await api.put('/app/settings', { ...s, texts: {} })
})

test('APP-07 v1.8.0 refresh schedule: background in hours, while active in minutes', async ({ page, api }) => {
  await open(page, '#/app', '/api/app/stats')
  await page.getByTestId('app-tab-settings').click()
  await page.getByTestId('refresh-interval-unit').selectOption('60')
  await page.getByTestId('refresh-interval').fill('6')
  await page.getByTestId('refresh-active').fill('5')
  await page.getByTestId('app-settings-save').click()
  await expect.poll(async () => (await api.get('/app/settings')).refresh?.interval_minutes).toBe(360)
  expect((await api.get('/app/settings')).refresh.active_minutes).toBe(5)
  await page.reload()
  await page.getByTestId('app-tab-settings').click()
  await expect(page.getByTestId('refresh-interval')).toHaveValue('6') // shown in hours again
  await page.getByTestId('refresh-active').fill('2000')
  await page.getByTestId('app-settings-save').click()
  await expect(page.getByTestId('toast').filter({ hasText: '۱۴۴۰' }).last()).toBeVisible()
  const s = await api.get('/app/settings')
  await api.put('/app/settings', { ...s, refresh: { ...s.refresh, interval_minutes: 0, active_minutes: 0 } })
})

test('APP-08 v1.8.0 refresh per user: the table, filters and progress render with the API total (statuses and retry: TestAppRefreshUsers)', async ({ page, api }) => {
  await open(page, '#/app', '/api/app/stats')
  const users = page.getByTestId('refresh-users')
  await expect(users).toBeVisible()
  await expect(page.getByTestId('refresh-users-progress')).toBeVisible()
  // the API's view and the page agree (no app device yet in a fresh panel: empty list is fine)
  const r = await api.get('/app/refresh-users')
  await expect(users).toContainText(String(r.total).replace(/\d/g, (d) => '۰۱۲۳۴۵۶۷۸۹'[d]))
})
