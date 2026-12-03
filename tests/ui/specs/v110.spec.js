// v1.1.0 UI: "create a group with the user's name", host bulk access,
// IP pool sync/access/wizard controls (the test node has no agent, so the
// node-dependent actions must be refused or disabled: fail-closed).
import { test, expect, open, uid, Api } from '../helpers.js'

let fx
test.beforeAll(async () => {
  const api = await Api.open()
  const id = uid()
  const node = await api.createNode('v11-' + id, `v11-${id}.example.com`)
  const wg = await api.createCore('wireguard', 'v11-wg-' + id, { port: 40000 + Math.floor(Math.random() * 20000), mtu: 1420 })
  const hosts = []
  for (let i = 0; i < 3; i++) hosts.push(await api.createHost({ remark: `v11-h${i}-${id}`, address: `h${i}-${id}.example.com`, protocol: 'wireguard', core_id: wg.id }))
  const g = await api.createGroup('v11g-' + id)
  fx = { id, node, hosts, g }
  await api.dispose()
})

test('V11-01 new user with "create a group with the same name": group created and joined in one step', async ({ page, api }) => {
  await open(page, '#/users', '/api/users')
  await page.getByTestId('users-new').click()
  const f = page.getByTestId('user-form')
  const name = 'u1_' + fx.id
  await f.getByTestId('uf-username').fill(name)
  await f.getByTestId('uf-create-group').getByText('گروهی با همین نام ساخته شود؟').click()
  await expect(f.getByTestId('uf-create-group').locator('input[type=checkbox]')).toBeChecked()
  await f.getByTestId('uf-save').click()
  await expect(f).toBeHidden()
  const groups = (await api.get('/groups')).groups
  const g = groups.find((x) => x.name === name)
  expect(g, 'group named like the user').toBeTruthy()
  const u = (await api.get('/users?search=' + name)).users.find((x) => x.username === name)
  expect(u.group_ids).toContain(g.id)
  // a new user whose name is already a group's name: refused, nothing created
  await api.createGroup('u2_' + fx.id)
  await expect(api.post('/users', { username: 'u2_' + fx.id, create_group: true })).rejects.toThrow(/گروهی با نام/)
  expect((await api.get('/users?search=u2_' + fx.id)).users.length).toBe(0)
})

test('V11-02 hosts: select several, add them to a group, then make them Ungrouped — one result per host', async ({ page, api }) => {
  await open(page, '#/hosts', '/api/hosts')
  await page.getByTestId('host-search').fill(fx.id)
  const cards = page.getByTestId('host-card')
  await expect(cards).toHaveCount(3)
  for (let i = 0; i < 3; i++) await cards.nth(i).getByTestId('host-pick').check()
  await expect(page.getByTestId('host-bulk')).toBeVisible()
  await page.getByTestId('host-bulk-mode').selectOption('add_group')
  await page.getByTestId('host-bulk-group').selectOption(String(fx.g.id))
  await page.getByTestId('host-bulk-apply').click()
  await expect(page.getByTestId('host-bulk-result')).toBeVisible()
  for (const h of fx.hosts) expect((await api.get('/hosts')).hosts.find((x) => x.id === h.id).group_ids).toContain(fx.g.id)
  const r = await api.post('/hosts/bulk-access', { ids: fx.hosts.map((h) => h.id), mode: 'ungroup' })
  expect(r.results.every((x) => x.ok)).toBe(true)
  for (const h of fx.hosts) expect((await api.get('/hosts')).hosts.find((x) => x.id === h.id).access).toBe('ungrouped')
})

test('V11-03 IP pool on a node without agent: sync disabled, shared access refused, wizard refuses an offline node', async ({ page, api }) => {
  const ip = await api.post(`/nodes/${fx.node.id}/ips`, { public_ip: `198.51.100.${10 + Math.floor(Math.random() * 200)}`, local_ip: '', provider: 'manual', kind: 'secondary' })
  await open(page, '#/nodes', '/api/nodes')
  await page.getByText(fx.node.name, { exact: true }).first().click()
  const pool = page.getByTestId('ippool')
  await expect(pool).toBeVisible()
  await expect(pool.getByTestId('ippool-sync')).toBeDisabled()
  await expect(pool.getByTestId('ippool-synced')).toBeVisible()
  // access filter and the per-IP access badge
  await expect(pool.getByTestId('ippool-row-access').first()).toBeVisible()
  await expect(api.post(`/nodes/${fx.node.id}/ips/${ip.id}/access`, { access: 'public' })).rejects.toThrow(/v1\.1\.0/)
  // the wizard opens and walks its two steps; the run is refused (node offline)
  await pool.getByTestId('ippool-wizard').first().click()
  const wz = page.getByTestId('ip-wizard')
  await expect(wz).toBeVisible()
  await wz.getByTestId('wz-public').check()
  await wz.getByTestId('wz-next').click()
  await expect(wz.getByTestId('wz-xray')).toBeVisible()
  await wz.getByTestId('wz-wg').check()
  await wz.getByTestId('wz-run').click()
  await expect(wz.getByTestId('wz-error')).toContainText('v1.1.0')
  const st = await api.status(`/ip-wizard/options`)
  expect(st).toBe(200)
})
