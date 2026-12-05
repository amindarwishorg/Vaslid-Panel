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
