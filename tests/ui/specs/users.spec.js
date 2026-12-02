// Users page: USR-01, USR-08, USR-09, USR-12 plus create/edit/delete forms,
// bulk create, search, status tabs, group filter, pagination, confirmations.
import { test, expect, GiB, toFa, open, confirmDialog, patchApi, uid, isApi } from '../helpers.js'
import { formatJalali } from '../../../web/src/lib/jalali.js'

test.use({ permissions: ['clipboard-read', 'clipboard-write'] })

const now = () => Math.floor(Date.now() / 1000)
const rows = (page) => page.getByTestId('user-row')
const row = (page, name) => rows(page).filter({ has: page.getByTestId('user-name').getByText(name, { exact: true }) })

async function openUsers(page) {
  await open(page, '#/users', '/api/users/summary')
  await expect(page.getByTestId('users-table')).toBeVisible()
}
async function search(page, q, expectRows) {
  await page.getByTestId('users-search').fill(q)
  if (expectRows !== undefined) {
    if (expectRows === 0) await expect(page.getByTestId('users-empty')).toBeVisible()
    else await expect(rows(page)).toHaveCount(expectRows)
  }
}

test('USR-01 users box: total with online/offline counts from the API', async ({ page, api }) => {
  const before = (await api.get('/users/summary')).counts
  const p = 'u01' + uid()
  await api.bulkUsers(p + '_', 3)
  const [first] = await api.usersByPrefix(p)
  await api.post(`/users/${first.id}/status`, { status: 'disabled' })

  const resp = page.waitForResponse(isApi('/api/users/summary'))
  await openUsers(page)
  const shown = (await (await resp).json()).counts
  const now_ = (await api.get('/users/summary')).counts
  expect(shown).toEqual(now_)
  expect(now_.total).toBe(before.total + 3)
  expect(now_.by_status.disabled).toBe(before.by_status.disabled + 1)
  expect(now_.online + now_.offline).toBe(now_.total)

  await expect(page.getByTestId('users-box-total')).toHaveText(toFa(now_.total))
  await expect(page.getByTestId('users-box-online')).toContainText(`آنلاین ${toFa(now_.online)}`)
  await expect(page.getByTestId('users-box-online')).toContainText(`آفلاین ${toFa(now_.offline)}`)
  for (const s of ['active', 'limited', 'expired', 'on_hold', 'disabled']) {
    await expect(page.getByTestId('users-box-' + s).locator('.value')).toContainText(toFa(now_.by_status[s]))
  }

  // online users only exist with a real node; inject them to check the rendering
  await patchApi(page, '/api/users/summary', (j) => ({ ...j, counts: { ...j.counts, total: 10, online: 4, offline: 6 } }))
  await openUsers(page)
  await expect(page.getByTestId('users-box-total')).toHaveText('۱۰')
  await expect(page.getByTestId('users-box-online')).toContainText('آنلاین ۴')
  await expect(page.getByTestId('users-box-online')).toContainText('آفلاین ۶')
})

test('USR-09 list columns: name, last online, status, used/remaining, days left', async ({ page, api }) => {
  const p = 'u09' + uid()
  const exp = now() + 30 * 86400 + 3600
  const a = await api.createUser({ username: p + '_a', gb: 10, expire_at: exp })
  const b = await api.createUser({ username: p + '_b' }) // unlimited
  await openUsers(page)
  const heads = await page.getByTestId('users-table').locator('thead th').allTextContents()
  expect(heads.map((h) => h.trim())).toEqual(['', 'کاربر', 'وضعیت', 'مصرف', 'روز باقی‌مانده'])
  await search(page, p, 2)

  const ra = row(page, a.username)
  await expect(ra.getByTestId('user-last-online')).toHaveText('هرگز متصل نشده')
  await expect(ra.getByTestId('user-status')).toHaveText('فعال')
  await expect(ra.getByTestId('user-usage')).toHaveText('0 B / 10.00 GB')
  await expect(ra.getByTestId('user-remaining')).toHaveText('باقی‌مانده: 10.00 GB')
  await expect(ra.getByTestId('user-days-left')).toContainText('۳۰ روز')
  await expect(ra.getByTestId('user-expire-date')).toHaveText(toFa(formatJalali(exp)))

  const rb = row(page, b.username)
  await expect(rb.getByTestId('user-usage')).toHaveText('0 B / ∞')
  await expect(rb.getByTestId('user-remaining')).toHaveCount(0)
  await expect(rb.getByTestId('user-days-left')).toHaveText('نامحدود')

  // "online now" / last online / usage need traffic from a node: inject it
  await patchApi(page, '/api/users', (j) => ({
    ...j, users: j.users.map((u) => u.username === a.username ? { ...u, online: true, last_online_at: now() - 5, used_bytes: 2.5 * GiB }
      : u.username === b.username ? { ...u, online: false, last_online_at: now() - 7200, used_bytes: 3 * GiB } : u),
  }))
  await openUsers(page)
  await search(page, p, 2)
  await expect(ra.getByTestId('user-last-online')).toHaveText('هم‌اکنون آنلاین')
  await expect(ra.getByTestId('user-online-dot')).toHaveClass(/\bon\b/)
  await expect(ra.getByTestId('user-usage')).toHaveText('2.50 GB / 10.00 GB')
  await expect(ra.getByTestId('user-remaining')).toHaveText('باقی‌مانده: 7.50 GB')
  await expect(ra.locator('.bar i')).toHaveAttribute('style', /width: 25%/)
  await expect(rb.getByTestId('user-last-online')).toHaveText('۲ ساعت پیش')
  await expect(rb.getByTestId('user-online-dot')).not.toHaveClass(/\bon\b/)
  await expect(rb.getByTestId('user-usage')).toHaveText('3.00 GB / ∞')
})

test('USR-12 user popup shows the values the user was created with', async ({ page, api }) => {
  const g = await api.createGroup('g12' + uid())
  const exp = now() + 30 * 86400 + 3600
  const u = await api.createUser({ username: 'u12' + uid(), gb: 10, expire_at: exp, devices: 3, speed: 20, note: 'note twelve', groups: [g.id] })
  const full = await api.get(`/users/${u.id}`)
  expect(full.days_left).toBeGreaterThanOrEqual(30)
  await openUsers(page)
  await search(page, u.username, 1)
  await row(page, u.username).click()

  const d = page.getByTestId('user-detail')
  await expect(d.getByTestId('modal-title')).toHaveText(u.username)
  await expect(d.getByTestId('ud-status')).toHaveText('فعال')
  await expect(d.getByTestId('ud-last-online')).toHaveText('هرگز متصل نشده')
  await expect(d.getByTestId('ud-used')).toHaveText('0 B')
  await expect(d.getByTestId('ud-remaining')).toHaveText('10.00 GB')
  await expect(d.getByTestId('ud-days-left')).toHaveText(toFa(full.days_left))
  await expect(d.getByTestId('ud-expire')).toHaveText(toFa(formatJalali(exp)))
  await expect(d.getByTestId('ud-devices')).toHaveText('۰ / ۳')
  await expect(d.getByTestId('ud-speed')).toHaveText('۲۰ Mbps')
  await expect(d.getByTestId('ud-created')).toHaveText(`ساخته شده در: ${toFa(formatJalali(full.created_at, true))}`)
  await expect(d.getByTestId('ud-groups')).toContainText(g.name)
  await expect(d.getByTestId('ud-note')).toContainText('note twelve')
  expect(full.sub_url).toContain(u.sub_token)
  await expect(d.getByTestId('ud-sub-url')).toHaveText(full.sub_url)
  for (const b of ['ud-links', 'ud-devices-btn', 'ud-edit', 'ud-reset-usage', 'ud-reset-links', 'ud-toggle-status', 'ud-delete']) {
    await expect(d.getByTestId(b)).toBeVisible()
  }

  // copy the subscription link
  await d.getByTestId('copy-btn').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'کپی شد' })).toBeVisible()
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(full.sub_url)

  // unlimited user: popup says unlimited everywhere
  const v = await api.createUser({ username: 'u12v' + uid() })
  await d.getByTestId('modal-close').click()
  await search(page, v.username, 1)
  await row(page, v.username).click()
  await expect(d.getByTestId('ud-remaining')).toHaveText('نامحدود')
  await expect(d.getByTestId('ud-days-left')).toHaveText('نامحدود')
  await expect(d.getByTestId('ud-devices')).toHaveText('۰ / ∞')
  await expect(d.getByTestId('ud-speed')).toHaveText('نامحدود')
  await expect(d.getByTestId('ud-groups')).toContainText('بدون گروه')
  await page.keyboard.press('Escape')
  await expect(d).toBeHidden()
})

test('USR-08 select all / several users → bulk status change and bulk delete with confirmation', async ({ page, api }) => {
  const p = 'u08' + uid()
  await api.bulkUsers(p + '_', 4)
  await openUsers(page)
  await search(page, p, 4)

  await page.getByTestId('select-all').check()
  await expect(page.getByTestId('bulk-count')).toHaveText('۴ انتخاب شده')
  await expect(page.getByTestId('bulk-select-all-matching')).toHaveCount(0) // everything fits on one page
  for (const cb of await page.getByTestId('user-select').all()) await expect(cb).toBeChecked()
  await expect(page.getByTestId('bulk-apply')).toBeDisabled()
  await page.getByTestId('bulk-status').selectOption('disabled')

  // cancel: nothing changes
  await page.getByTestId('bulk-apply').click()
  await confirmDialog(page, { text: '۴ — وضعیت کاربران انتخاب‌شده تغییر کند؟', accept: false })
  await expect(page.getByTestId('bulk-bar')).toBeVisible()
  expect((await api.usersByPrefix(p)).every((u) => u.status === 'active')).toBe(true)

  await page.getByTestId('bulk-apply').click()
  await confirmDialog(page, { text: '۴ — وضعیت کاربران انتخاب‌شده تغییر کند؟' })
  await expect(page.getByTestId('toast').filter({ hasText: 'انجام شد' })).toBeVisible()
  await expect(page.getByTestId('bulk-bar')).toBeHidden()
  await expect(rows(page).getByTestId('user-status').filter({ hasText: 'غیرفعال' })).toHaveCount(4)
  expect((await api.usersByPrefix(p)).map((u) => u.status)).toEqual(['disabled', 'disabled', 'disabled', 'disabled'])

  // select two rows → delete them
  const names = (await rows(page).getByTestId('user-name').allTextContents()).map((s) => s.trim())
  await rows(page).nth(0).getByTestId('user-select').check()
  await rows(page).nth(1).getByTestId('user-select').check()
  await expect(page.getByTestId('bulk-count')).toHaveText('۲ انتخاب شده')
  await expect(page.getByTestId('select-all')).not.toBeChecked()
  await page.getByTestId('bulk-delete').click()
  await confirmDialog(page, { text: '۲ — کاربران انتخاب‌شده حذف شوند؟', accept: false })
  await expect(rows(page)).toHaveCount(4)
  await page.getByTestId('bulk-delete').click()
  await confirmDialog(page, { text: '۲ — کاربران انتخاب‌شده حذف شوند؟' })
  await expect(rows(page)).toHaveCount(2)
  const left = (await api.usersByPrefix(p)).map((u) => u.username).sort()
  expect(left).toEqual(names.slice(2).sort())
  for (const n of names.slice(0, 2)) await expect(row(page, n)).toHaveCount(0)
})

test('USR-04 bulk create popup creates the users', async ({ page, api }) => {
  const p = 'u04' + uid()
  await openUsers(page)
  await page.getByTestId('users-bulk-create').click()
  const f = page.getByTestId('bulk-form')
  await f.getByTestId('bf-prefix').fill(p)
  await f.getByTestId('bf-count').fill('3')
  await f.getByTestId('bf-start').fill('5')
  await f.getByTestId('bf-gb').fill('1.5')
  await expect(f).toContainText(`${p}5 … ${p}7`)
  await f.getByTestId('bf-save').click()
  await expect(f.getByTestId('bf-result')).toHaveText('۳ کاربر با موفقیت ساخته شد')
  await f.getByTestId('modal-close').click()
  await expect(f).toBeHidden()
  const us = await api.usersByPrefix(p)
  expect(us.map((u) => u.username).sort()).toEqual([p + '5', p + '6', p + '7'])
  expect(us.every((u) => u.data_limit === 1.5 * GiB)).toBe(true)
  await search(page, p, 3)
})

test('USR-05/15/17 create, edit, disable and delete a user through the forms', async ({ page, api }) => {
  const g = await api.createGroup('g05' + uid())
  const name = 'u05' + uid()
  const expText = formatJalali(now() + 15 * 86400)
  await openUsers(page)

  await page.getByTestId('users-new').click()
  const f = page.getByTestId('user-form')
  await expect(f.getByTestId('modal-title')).toHaveText('ساخت کاربر جدید')
  // validation: username rules are enforced in the form
  await f.getByTestId('uf-username').fill('a!')
  await f.getByTestId('uf-save').click()
  await expect(f.getByTestId('uf-error')).toContainText('نام کاربری فقط حروف انگلیسی')
  await f.getByTestId('uf-username').fill(name)
  await f.getByTestId('uf-gb').fill('5')
  await f.getByTestId('date-input').fill(expText)
  await f.getByTestId('uf-devices').fill('2')
  await f.getByTestId('uf-speed').fill('10')
  await f.getByTestId('uf-note').fill('hello note')
  await f.getByTestId('uf-group').filter({ hasText: g.name }).click()
  await expect(f.getByTestId('uf-group').filter({ hasText: g.name })).toHaveClass(/\bon\b/)
  await f.getByTestId('uf-save').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'کاربر ساخته شد' })).toBeVisible()
  await expect(f).toBeHidden()

  const [created] = await api.usersByPrefix(name)
  expect(created).toMatchObject({ username: name, data_limit: 5 * GiB, device_limit: 2, speed_limit_mbps: 10, note: 'hello note', group_ids: [g.id], status: 'active' })
  expect(formatJalali(created.expire_at)).toBe(expText)
  await search(page, name, 1)
  await expect(row(page, name).getByTestId('user-usage')).toHaveText('0 B / 5.00 GB')

  // edit: same fields, prefilled
  await row(page, name).click()
  const d = page.getByTestId('user-detail')
  await d.getByTestId('ud-edit').click()
  await expect(f.getByTestId('modal-title')).toHaveText('ویرایش کاربر ' + name)
  await expect(f.getByTestId('uf-username')).toHaveValue(name)
  await expect(f.getByTestId('uf-gb')).toHaveValue('5')
  await expect(f.getByTestId('date-input')).toHaveValue(expText)
  await expect(f.getByTestId('uf-devices')).toHaveValue('2')
  await expect(f.getByTestId('uf-speed')).toHaveValue('10')
  await expect(f.getByTestId('uf-note')).toHaveValue('hello note')
  await expect(f.getByTestId('uf-group').filter({ hasText: g.name })).toHaveClass(/\bon\b/)
  await f.getByTestId('uf-gb').fill('7.5')
  await f.getByTestId('uf-save').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'کاربر ذخیره شد' })).toBeVisible()
  await expect(d.getByTestId('ud-remaining')).toHaveText('7.50 GB')
  expect((await api.get(`/users/${created.id}`)).data_limit).toBe(7.5 * GiB)
  await expect(row(page, name).getByTestId('user-usage')).toHaveText('0 B / 7.50 GB')

  // disable / enable with confirmation
  await expect(d.getByTestId('ud-toggle-status')).toHaveText('غیرفعال کردن')
  await d.getByTestId('ud-toggle-status').click()
  await confirmDialog(page, { text: 'کاربر غیرفعال شود؟', accept: false })
  await expect(d.getByTestId('ud-status')).toHaveText('فعال')
  await d.getByTestId('ud-toggle-status').click()
  await confirmDialog(page, { text: 'کاربر غیرفعال شود؟' })
  await expect(d.getByTestId('ud-status')).toHaveText('غیرفعال')
  await expect(d.getByTestId('ud-toggle-status')).toHaveText('فعال کردن')
  expect((await api.get(`/users/${created.id}`)).status).toBe('disabled')
  await expect(row(page, name).getByTestId('user-status')).toHaveText('غیرفعال')
  await d.getByTestId('ud-toggle-status').click()
  await confirmDialog(page, { text: 'کاربر فعال شود؟' })
  await expect(d.getByTestId('ud-status')).toHaveText('فعال')

  // delete with confirmation
  await d.getByTestId('ud-delete').click()
  await confirmDialog(page, { text: `کاربر ${name} حذف شود؟ این کار قابل بازگشت نیست.`, accept: false })
  await expect(d).toBeVisible()
  await d.getByTestId('ud-delete').click()
  await confirmDialog(page, { text: `کاربر ${name} حذف شود؟` })
  await expect(page.getByTestId('toast').filter({ hasText: 'کاربر حذف شد' })).toBeVisible()
  await expect(d).toBeHidden()
  await expect(page.getByTestId('users-empty')).toBeVisible()
  expect(await api.status(`/users/${created.id}`)).toBe(404)
})

test('USR-03/07 search, status filter tabs with counts, group filter', async ({ page, api }) => {
  const p = 'u07' + uid()
  const g = await api.createGroup('g07' + uid())
  await api.bulkUsers(p + '_', 3)
  const us = await api.usersByPrefix(p)
  await api.post(`/users/${us[0].id}/status`, { status: 'disabled' })
  await api.put(`/users/${us[1].id}`, { username: us[1].username, data_limit_gb: 0, expire_at: null, device_limit: 0, speed_limit_mbps: 0, note: '', on_hold: false, group_ids: [g.id] })
  const sum = (await api.get('/users/summary')).counts

  await openUsers(page)
  await expect(page.getByTestId('status-tab-all')).toHaveClass(/\bon\b/)
  await expect(page.getByTestId('status-tab-all').getByTestId('tab-count')).toHaveText(toFa(sum.total))
  for (const s of ['active', 'limited', 'expired', 'on_hold', 'disabled']) {
    await expect(page.getByTestId('status-tab-' + s).getByTestId('tab-count')).toHaveText(toFa(sum.by_status[s]))
  }

  await search(page, p, 3)
  await search(page, us[2].username, 1)
  await expect(rows(page).getByTestId('user-name')).toHaveText(us[2].username)
  await search(page, 'zz' + uid(), 0)
  await expect(page.getByTestId('users-empty')).toHaveText('کاربری یافت نشد')
  await search(page, p, 3)

  await page.getByTestId('status-tab-disabled').click()
  await expect(page.getByTestId('status-tab-disabled')).toHaveClass(/\bon\b/)
  await expect(rows(page)).toHaveCount(1)
  await expect(rows(page).getByTestId('user-name')).toHaveText(us[0].username)
  await page.getByTestId('status-tab-active').click()
  await expect(rows(page)).toHaveCount(2)
  await expect(rows(page).getByTestId('user-status').filter({ hasText: 'فعال' })).toHaveCount(2)
  await page.getByTestId('status-tab-all').click()
  await expect(rows(page)).toHaveCount(3)

  await page.getByTestId('users-group-filter').selectOption(String(g.id))
  await expect(rows(page)).toHaveCount(1)
  await expect(rows(page).getByTestId('user-name')).toHaveText(us[1].username)
  await page.getByTestId('users-group-filter').selectOption('none')
  await expect(rows(page)).toHaveCount(2)
  await page.getByTestId('users-group-filter').selectOption('')
  await expect(rows(page)).toHaveCount(3)
})

test('USR-18 pagination (20 per page) and select-all-matching bulk delete', async ({ page, api }) => {
  const p = 'u18' + uid()
  await api.bulkUsers(p + '_', 25)
  await openUsers(page)
  await page.getByTestId('per-page').selectOption('20')
  await search(page, p, 20)
  await expect(page.getByTestId('page-info')).toHaveText('۱ / ۲')
  await expect(page.getByText('مجموع ۲۵')).toBeVisible()
  await expect(page.getByTestId('page-prev')).toBeDisabled()
  await expect(page.getByTestId('page-next')).toBeEnabled()
  const first = await rows(page).getByTestId('user-name').allTextContents()

  await page.getByTestId('page-next').click()
  await expect(rows(page)).toHaveCount(5)
  await expect(page.getByTestId('page-info')).toHaveText('۲ / ۲')
  await expect(page.getByTestId('page-next')).toBeDisabled()
  const second = await rows(page).getByTestId('user-name').allTextContents()
  expect(new Set([...first, ...second]).size).toBe(25) // no user on both pages

  await page.getByTestId('page-prev').click()
  await expect(rows(page)).toHaveCount(20)
  await expect(page.getByTestId('page-info')).toHaveText('۱ / ۲')

  await page.getByTestId('per-page').selectOption('50')
  await expect(rows(page)).toHaveCount(25)
  await expect(page.getByTestId('page-info')).toHaveText('۱ / ۱')
  await page.getByTestId('per-page').selectOption('20')
  await expect(rows(page)).toHaveCount(20)

  // select the page, then every matching user (25), then delete them
  await page.getByTestId('select-all').check()
  await expect(page.getByTestId('bulk-count')).toHaveText('۲۰ انتخاب شده')
  await expect(page.getByTestId('bulk-select-all-matching')).toHaveText('انتخاب همه ۲۵')
  await page.getByTestId('bulk-select-all-matching').click()
  await expect(page.getByTestId('bulk-count')).toHaveText('۲۵ انتخاب شده')
  const total = (await api.get('/users/summary')).counts.total
  await page.getByTestId('bulk-delete').click()
  await confirmDialog(page, { text: '۲۵ — کاربران انتخاب‌شده حذف شوند؟' })
  await expect(page.getByTestId('users-empty')).toBeVisible()
  expect(await api.usersByPrefix(p)).toHaveLength(0)
  // only the users matching the search were deleted
  expect((await api.get('/users/summary')).counts.total).toBe(total - 25)
})
