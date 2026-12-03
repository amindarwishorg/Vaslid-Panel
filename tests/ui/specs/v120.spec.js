// v1.2.0 UI: PPTP removed, user creation with group options, core
// placement (Node -> IP -> Group), IP pool without manual refresh (two
// tabs, double clicks), the main IP on a node without a v1.2.0 agent.
// The test node has no agent; the release -> free flow confirmed by a real
// agent is covered by internal/api TestV120MainIPAndIPCoresWithRealAgent.
import { test, expect, open, confirmDialog, uid, Api } from '../helpers.js'

let fx
test.beforeAll(async () => {
  const api = await Api.open()
  const id = uid()
  const node = await api.createNode('v12-' + id, `v12-${id}.example.com`)
  const g = await api.createGroup('v12g-' + id)
  const n = 1 + Math.floor(Math.random() * 250)
  const ip = await api.post(`/nodes/${node.id}/ips`, { public_ip: `203.0.113.${n}`, local_ip: '', provider: 'manual', kind: 'secondary' })
  const main = await api.post(`/nodes/${node.id}/ips`, { public_ip: `192.0.2.${n}`, local_ip: '', provider: 'manual', kind: 'primary' })
  fx = { id, node, g, ip, main }
  await api.dispose()
})

async function openNode(page) {
  await open(page, '#/nodes', '/api/nodes')
  await page.getByText(fx.node.name, { exact: true }).first().click()
  await expect(page.getByTestId('ippool')).toBeVisible()
}

test('V12-01 PPTP is gone: no protocol tab, no wizard option, the API refuses a PPTP core', async ({ page, api }) => {
  await open(page, '#/cores', '/api/cores')
  await expect(page.getByTestId('core-proto-xray')).toBeVisible()
  await expect(page.getByTestId('core-proto-pptp')).toHaveCount(0)
  expect((await api.get('/ip-wizard/options')).protocols).not.toContain('pptp')
  await expect(api.createCore('pptp', 'pptp-' + fx.id)).rejects.toThrow(/400|نامعتبر/)
  expect((await api.get('/meta')).host_protocols).not.toContain('pptp')
})

test('V12-02 new user: custom-name group created and joined, existing group found by search, atomic on a name clash', async ({ page, api }) => {
  await open(page, '#/users', '/api/users')
  await page.getByTestId('users-new').click()
  const f = page.getByTestId('user-form')
  const name = 'u12_' + fx.id
  await f.getByTestId('uf-username').fill(name)
  await f.getByTestId('uf-group-search').fill(fx.g.name)
  await f.getByTestId('uf-group').filter({ hasText: fx.g.name }).click()
  await expect(f.getByTestId('uf-group-selected')).toContainText(fx.g.name)
  await f.getByTestId('uf-ng-custom').check()
  await f.getByTestId('uf-group-name').fill('team-' + fx.id)
  await f.getByTestId('uf-save').click()
  await expect(f).toBeHidden()
  const groups = (await api.get('/groups')).groups
  const team = groups.find((x) => x.name === 'team-' + fx.id)
  expect(team, 'custom group created').toBeTruthy()
  const u = (await api.get('/users?search=' + name)).users.find((x) => x.username === name)
  expect(u.group_ids.sort()).toEqual([fx.g.id, team.id].sort())
  // a clash with an existing group: refused, neither user nor group created
  await expect(api.post('/users', { username: 'u12b_' + fx.id, create_group: true, group_name: fx.g.name })).rejects.toThrow(/گروهی با نام/)
  expect((await api.get('/users?search=u12b_' + fx.id)).users.length).toBe(0)
})

test('V12-03 core placement: WireGuard core created with node and group; hosts exist and are in the group', async ({ page, api }) => {
  await open(page, '#/cores', '/api/cores')
  await page.getByTestId('core-proto-wireguard').click()
  await page.getByTestId('core-add').click()
  const m = page.getByTestId('core-add-modal')
  await m.getByTestId('cf-name').fill('v12-wg-' + fx.id)
  await m.getByTestId('cf-port').fill(String(30000 + Math.floor(Math.random() * 20000)))
  await m.getByTestId('pl-node').selectOption(String(fx.node.id))
  await expect(m.getByTestId('pl-ip')).toBeVisible()
  await m.getByTestId('pl-group').locator('input').fill(fx.g.name)
  await m.getByTestId('pl-group-chip').filter({ hasText: fx.g.name }).click()
  await m.getByTestId('cf-save').click()
  await expect(m).toBeHidden()
  const core = (await api.get('/cores?protocol=wireguard')).cores.find((c) => c.name === 'v12-wg-' + fx.id)
  expect(core.nodes.map((n) => n.node_id)).toEqual([fx.node.id])
  const hosts = (await api.get('/hosts')).hosts.filter((h) => h.core_id === core.id)
  expect(hosts.length).toBe(1)
  expect(hosts[0].group_ids).toEqual([fx.g.id])
  // an invalid placement leaves nothing behind
  await expect(api.post('/cores', { name: 'v12-bad-' + fx.id, protocol: 'wireguard', config: { port: 51999, mtu: 1420 }, placement: { node_id: fx.node.id, ip_id: 999999 } })).rejects.toThrow(/IP/)
  expect((await api.get('/cores?protocol=wireguard')).cores.find((c) => c.name === 'v12-bad-' + fx.id)).toBeUndefined()
})

test('V12-04 IP pool updates without a manual refresh: a change in one tab appears in another; a double click acts once', async ({ page, context, api }) => {
  await openNode(page)
  const other = await context.newPage()
  await openNode(other)
  const row = (p) => p.getByTestId('ippool-row').filter({ hasText: fx.ip.public_ip })
  await expect(row(other).getByTestId('ippool-row-status')).toHaveText('آزاد')
  // double click on "reserve": one request reaches the server
  const btn = row(page).getByRole('button', { name: 'رزرو' })
  let posts = 0
  page.on('request', (r) => { if (r.method() === 'POST' && r.url().includes(`/ips/${fx.ip.id}/reserve`)) posts++ })
  await btn.dblclick()
  await expect(row(page).getByTestId('ippool-row-status')).toHaveText('رزروشده')
  expect(posts).toBe(1)
  const events = (await api.get(`/nodes/${fx.node.id}/ips`)).events.filter((e) => e.ip_id === fx.ip.id && e.action === 'reserve')
  expect(events.length).toBe(1)
  // the other tab: no reload, only becoming visible again
  await other.bringToFront()
  await other.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(row(other).getByTestId('ippool-row-status')).toHaveText('رزروشده')
  // and back (the release of a reservation is immediate)
  await api.post(`/nodes/${fx.node.id}/ips/${fx.ip.id}/release`)
  await page.bringToFront()
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(row(page).getByTestId('ippool-row-status')).toHaveText('آزاد')
  await other.close()
})

test('V12-05 main IP on a node without a v1.2.0 agent: public and fixed; dedicating it is refused with the reason', async ({ page, api }) => {
  await openNode(page)
  const row = page.getByTestId('ippool-row').filter({ hasText: fx.main.public_ip })
  await expect(row.getByTestId('ippool-main')).toBeVisible()
  await expect(row.getByTestId('ippool-row-access')).toHaveText('IP اصلی (عمومی)')
  await expect(row.getByTestId('ippool-assign')).toHaveCount(0)
  await expect(page.getByTestId('ippool-egress')).toContainText('v1.1.0')
  const u = await api.createUser({ username: 'v12m' + fx.id })
  await expect(api.post(`/nodes/${fx.node.id}/ips/${fx.main.id}/access`, { access: 'selected', user_ids: [u.id] })).rejects.toThrow(/IP اصلی|پشتیبانی|آپدیت/)
  await expect(api.post(`/nodes/${fx.node.id}/egress-mode`, { owner_egress: false })).rejects.toThrow(/v1.2.0/)
  // wizard on the main IP: the access stays fixed
  await row.getByTestId('ippool-wizard').click()
  await expect(page.getByTestId('ip-wizard')).toContainText('IP اصلی نود همیشه عمومی است')
  await page.getByTestId('wz-next').click()
  await page.getByTestId('wz-all').click()
  await expect(page.getByTestId('wz-ikev2')).toBeChecked() // main IP: IPsec possible (node-wide core)
  await page.keyboard.press('Escape')
})

test('V12-06 wizard on a pool IP of an old agent: IPsec disabled with the reason, TLS needs a domain', async ({ page }) => {
  await openNode(page)
  const row = page.getByTestId('ippool-row').filter({ hasText: fx.ip.public_ip })
  await row.getByTestId('ippool-wizard').click()
  const wz = page.getByTestId('ip-wizard')
  await wz.getByTestId('wz-next').click()
  await expect(wz.getByTestId('wz-ipsec-why')).toContainText('v1.2.0')
  await expect(wz.getByTestId('wz-ikev2')).toBeDisabled()
  await wz.getByTestId('wz-all').click()
  await expect(wz.getByTestId('wz-ikev2')).not.toBeChecked()
  await expect(wz.getByTestId('wz-x-vless-tcp-tls')).toBeDisabled()
  await expect(wz.getByTestId('wz-x-vless-tcp-reality')).toBeChecked()
  await expect(wz.getByTestId('wz-why').first()).toContainText('دامنه')
})
