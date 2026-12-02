// Groups page: GRP-01 (cards), GRP-02 ("no group" box), GRP-03 (add popup).
import { test, expect, open, confirmDialog, uid, isApi, toFa, Api } from '../helpers.js'

const port = () => 20000 + Math.floor(Math.random() * 20000)
const gcard = (page, name) => page.getByTestId('group-card').filter({ has: page.getByTestId('group-name').getByText(name, { exact: true }) })

let fx
test.beforeAll(async () => {
  const api = await Api.open()
  const id = uid()
  const xr = await api.createCore('xray', 'grp-xr-' + id, { rules: [] })
  const wg = await api.createCore('wireguard', 'grp-wg-' + id, { port: port(), mtu: 1420 })
  const vl = await api.createInbound(xr.id, { tag: 'gvl-' + id, protocol: 'vless', transport: 'tcp', security: 'none', port: port() })
  const tr = await api.createInbound(xr.id, { tag: 'gtr-' + id, protocol: 'trojan', transport: 'tcp', security: 'none', port: port() })
  const R = 'grp-x-' + id, R2 = 'grp-y-' + id
  const hVl = await api.createHost({ remark: R, address: 'a.example.com', protocol: 'vless', core_id: xr.id, inbound_id: vl.id })
  const hTr = await api.createHost({ remark: R, address: 'a.example.com', protocol: 'trojan', core_id: xr.id, inbound_id: tr.id })
  const hY = await api.createHost({ remark: R2, address: 'b.example.com', protocol: 'vless', core_id: xr.id, inbound_id: vl.id })
  const hWg = await api.createHost({ remark: 'grp-w-' + id, address: '198.51.100.8', protocol: 'wireguard', core_id: wg.id })
  const hWg2 = await api.createHost({ remark: 'grp-w2-' + id, address: '198.51.100.9', protocol: 'wireguard', core_id: wg.id })
  const user = await api.createUser({ username: 'grpu' + id })
  fx = { id, xr, wg, R, R2, hVl, hTr, hY, hWg, hWg2, user }
  await api.dispose()
})

async function openGroups(page) {
  const r = page.waitForResponse(isApi('/api/groups'))
  await open(page, '#/groups')
  const data = await (await r).json()
  await expect(page.getByTestId('group-add')).toBeVisible()
  return data
}

test('GRP-03 add-group popup: name, note, hosts all / some / one, members', async ({ page, api }) => {
  await openGroups(page)
  await page.getByTestId('group-add').click()
  const f = page.getByTestId('group-form')
  await expect(f.getByTestId('modal-title')).toHaveText('افزودن گروه جدید')
  const name = 'grp-new-' + fx.id
  await f.getByTestId('gf-name').fill(name)
  await f.getByTestId('gf-note').fill('note for ' + name)

  // Xray hosts are grouped by host name: "select all" of one section (all)
  const secR = f.getByTestId('gf-xray-section').filter({ has: page.getByTestId('gf-section-name').getByText(`${fx.R} @ همه نودها`, { exact: true }) })
  await expect(secR.getByTestId('gf-host')).toHaveCount(2)
  await expect(secR.getByTestId('gf-host')).toHaveText([`VLESS · ${fx.xr.name}`, `TROJAN · ${fx.xr.name}`])
  await expect(secR.getByTestId('gf-section-toggle')).toHaveText('انتخاب همه')
  await secR.getByTestId('gf-section-toggle').click()
  for (const c of await secR.getByTestId('gf-host').all()) await expect(c).toHaveClass(/\bon\b/)
  await expect(secR.getByTestId('gf-section-toggle')).toHaveText('حذف همه')
  // one host of another Xray host name
  const secY = f.getByTestId('gf-xray-section').filter({ has: page.getByTestId('gf-section-name').getByText(`${fx.R2} @ همه نودها`, { exact: true }) })
  await secY.getByTestId('gf-host').click()
  await expect(secY.getByTestId('gf-host')).toHaveClass(/\bon\b/)
  // per-protocol section: some of the WireGuard hosts
  const secWg = f.getByTestId('gf-proto-section').filter({ has: page.getByTestId('gf-section-name').getByText('WIREGUARD', { exact: true }) })
  const wgChip = secWg.getByTestId('gf-host').filter({ hasText: fx.hWg.remark + ' · ' })
  await wgChip.click()
  await expect(wgChip).toHaveClass(/\bon\b/)
  await expect(secWg.getByTestId('gf-host').filter({ hasText: fx.hWg2.remark + ' · ' })).not.toHaveClass(/\bon\b/)
  await expect(secWg.getByTestId('gf-section-toggle')).toHaveText('انتخاب همه') // not all selected
  // a member
  await f.getByTestId('gf-user-search').fill(fx.user.username)
  const cand = f.getByTestId('gf-user').filter({ hasText: fx.user.username })
  await expect(cand).toHaveCount(1)
  await cand.locator('input').check()
  await expect(f).toContainText('۱ کاربر')

  await f.getByTestId('gf-save').click()
  await expect(f).toBeHidden()
  const g = (await api.get('/groups')).groups.find((x) => x.name === name)
  expect(g, 'group exists in the API').toBeTruthy()
  expect([...g.host_ids].sort((a, b) => a - b)).toEqual([fx.hVl.id, fx.hTr.id, fx.hY.id, fx.hWg.id].sort((a, b) => a - b))
  expect(g.note).toBe('note for ' + name)
  expect(g.user_count).toBe(1)
  expect((await api.get(`/groups/${g.id}`)).user_ids).toEqual([fx.user.id])

  const c = gcard(page, name)
  await expect(c).toBeVisible()
  await expect(c.getByTestId('group-users')).toHaveText('۱ کاربر')
  await expect(c.getByTestId('group-access')).toHaveText(`دسترسی به ${toFa(g.core_count)} هسته — ۴ هاست`)
  expect(g.core_count).toBe(2)
  await expect(c.getByTestId('group-note')).toHaveText('note for ' + name)
})

test('GRP-01 group cards: name, user count, core count, edit and delete', async ({ page, api }) => {
  const name = 'grp-c-' + fx.id
  const u2 = await api.createUser({ username: 'grpc' + uid() })
  const created = await api.createGroup(name, { note: 'first', host_ids: [fx.hWg2.id], user_ids: [u2.id] })
  const data = await openGroups(page)
  const g = data.groups.find((x) => x.id === created.id)
  const c = gcard(page, name)
  await expect(c.getByTestId('group-users')).toHaveText(`${toFa(g.user_count)} کاربر`)
  expect(g.user_count).toBe(1)
  await expect(c.getByTestId('group-access')).toHaveText(`دسترسی به ${toFa(g.core_count)} هسته — ${toFa(g.host_ids.length)} هاست`)
  expect(g.core_count).toBe(1)
  await expect(c.getByTestId('group-edit')).toBeVisible()
  await expect(c.getByTestId('group-delete')).toBeVisible()

  // edit: popup prefilled with name, note, selected hosts and members
  await c.getByTestId('group-edit').click()
  const f = page.getByTestId('group-form')
  await expect(f.getByTestId('modal-title')).toHaveText('ویرایش گروه')
  await expect(f.getByTestId('gf-name')).toHaveValue(name)
  await expect(f.getByTestId('gf-note')).toHaveValue('first')
  await expect(f.getByTestId('gf-host').filter({ hasText: fx.hWg2.remark + ' · ' })).toHaveClass(/\bon\b/)
  await expect(f.getByTestId('gf-host').filter({ hasText: fx.hWg.remark + ' · ' })).not.toHaveClass(/\bon\b/)
  await expect(f).toContainText('۱ کاربر')
  await f.getByTestId('gf-note').fill('second')
  await f.getByTestId('gf-save').click()
  await expect(f).toBeHidden()
  await expect(c.getByTestId('group-note')).toHaveText('second')
  expect((await api.get('/groups')).groups.find((x) => x.id === created.id).note).toBe('second')

  // delete with confirmation
  await c.getByTestId('group-delete').click()
  await confirmDialog(page, { text: `گروه «${name}» حذف شود؟`, accept: false })
  await expect(c).toHaveCount(1)
  await c.getByTestId('group-delete').click()
  await confirmDialog(page, { text: `گروه «${name}» حذف شود؟` })
  await expect(page.getByTestId('toast').filter({ hasText: 'گروه حذف شد' })).toBeVisible()
  await expect(c).toHaveCount(0)
  expect((await api.get('/groups')).groups.some((x) => x.id === created.id)).toBe(false)
})

test('GRP-02 "no group" box with users and public hosts/cores', async ({ page, api }) => {
  let data = await openGroups(page)
  const box = page.getByTestId('group-none')
  await expect(box).toContainText('بدون گروه')
  const ug = data.ungrouped
  await expect(box.getByTestId('group-none-users')).toHaveText(`${toFa(ug.user_count)} کاربر`)
  await expect(box.getByTestId('group-none-access')).toHaveText(`موارد عمومی: ${toFa(ug.public_host_ids.length)} هاست — ${toFa(ug.core_count)} هسته`)

  // one more user without a group → +1
  await api.createUser({ username: 'grpn' + uid() })
  data = await openGroups(page)
  expect(data.ungrouped.user_count).toBe(ug.user_count + 1)
  await expect(box.getByTestId('group-none-users')).toHaveText(`${toFa(ug.user_count + 1)} کاربر`)
})
