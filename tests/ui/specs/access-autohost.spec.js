// v1.0.1 host access (Public / Groups / Ungrouped) and automatic hosts:
// the result is checked through the API and the user's subscription, not
// only on screen.
import { test, expect, open, confirmDialog, uid, isApi, Api } from '../helpers.js'

const card = (page, remark) => page.getByTestId('host-card').filter({ has: page.getByTestId('host-remark').getByText(remark, { exact: true }) })
const subHosts = async (api, userId) => (await api.get(`/users/${userId}/subscription`)).items.map((i) => i.remark)

let fx
test.beforeAll(async () => {
  const api = await Api.open()
  const id = uid()
  const node = await api.createNode('acc-' + id, `acc-${id}.example.com`)
  const wg = await api.createCore('wireguard', 'acc-wg-' + id, { port: 30000 + Math.floor(Math.random() * 20000), mtu: 1420 })
  const user = await api.createUser({ username: 'acc' + id })
  const grp = await api.createGroup('acc-g-' + id)
  const member = await api.createUser({ username: 'accm' + id, groups: [grp.id] })
  await api.put(`/cores/${wg.id}/nodes`, { node_ids: [node.id] })
  const auto = (await api.get('/hosts')).hosts.find((h) => h.core_id === wg.id && h.origin === 'auto')
  const man = await api.createHost({ remark: 'acc-man-' + id, address: `man-${id}.example.com`, protocol: 'wireguard', core_id: wg.id, node_id: node.id })
  fx = { id, node, wg, user, grp, member, auto, man, autoOrig: auto }
  await api.dispose()
})

test('ACC-01 activating a core on a node creates its host automatically, Ungrouped (no access)', async ({ page, api }) => {
  const auto = (await api.get('/hosts')).hosts.filter((h) => h.core_id === fx.wg.id && h.origin === 'auto')
  expect(auto).toHaveLength(1)
  expect(auto[0].access).toBe('ungrouped')
  expect(auto[0].node_id).toBe(fx.node.id)
  expect(auto[0].address).toBe(fx.node.address)
  // idempotent: activating again does not duplicate it
  await api.put(`/cores/${fx.wg.id}/nodes`, { node_ids: [fx.node.id] })
  expect((await api.get('/hosts')).hosts.filter((h) => h.core_id === fx.wg.id && h.origin === 'auto')).toHaveLength(1)
  // nobody gets an Ungrouped host
  expect(await subHosts(api, fx.user.id)).not.toContain(fx.auto.remark)
  await open(page, '#/hosts', '/api/hosts')
  const c = card(page, fx.auto.remark)
  await expect(c.getByTestId('host-auto')).toBeVisible()
  await expect(c.getByTestId('host-access')).toHaveText('بدون گروه (برای هیچ کاربری قابل استفاده نیست)')
})

test('ACC-02 making a host Public in the form gives it to every user; groups only to members; deleting the group makes it Ungrouped', async ({ page, api }) => {
  expect(fx.man.access, 'new hosts are Ungrouped').toBe('ungrouped')
  expect(await subHosts(api, fx.user.id)).not.toContain(fx.man.remark)
  // the automatic host made Public is still not offered while its core was
  // never applied on the node (no agent here): never usable before ready
  const ah = { ...fx.auto, public: true, group_ids: [] }
  for (const k of ['access', 'state', 'state_detail', 'last_ping_ms', 'ping_at', 'created_at']) delete ah[k]
  await api.put(`/hosts/${fx.auto.id}`, ah)
  expect((await api.get('/hosts')).hosts.find((x) => x.id === fx.auto.id).state).toBe('pending')
  expect(await subHosts(api, fx.user.id)).not.toContain(fx.auto.remark)
  fx.auto = fx.man // the rest of the test works on the manual host
  await open(page, '#/hosts', '/api/hosts')
  await card(page, fx.auto.remark).getByTestId('host-edit').click()
  await page.getByTestId('hf-access-public').check()
  const saved = page.waitForResponse((r) => r.url().includes(`/api/hosts/${fx.auto.id}`) && r.request().method() === 'PUT')
  await page.getByTestId('hf-save').click()
  expect((await saved).ok()).toBe(true)
  let h = (await api.get('/hosts')).hosts.find((x) => x.id === fx.auto.id)
  expect(h.access).toBe('public')
  expect(h.customized, 'changing access is not customizing').toBe(false)
  expect((await api.get('/hosts')).hosts.find((x) => x.id === fx.man.id).origin).toBe('manual')
  expect(await subHosts(api, fx.user.id)).toContain(fx.auto.remark)
  // a public host cannot join a group (would silently narrow it)
  await expect(api.put(`/groups/${fx.grp.id}`, { name: fx.grp.name, note: '', host_ids: [fx.auto.id], user_ids: [fx.member.id] })).rejects.toThrow(/عمومی/)
  // switch to the group through the form
  await open(page, '#/hosts', '/api/hosts')
  await card(page, fx.auto.remark).getByTestId('host-edit').click()
  await page.getByTestId('hf-access-groups').check()
  await page.getByTestId('hf-group-' + fx.grp.id).check()
  await page.getByTestId('hf-save').click()
  await expect(card(page, fx.auto.remark).getByTestId('host-access')).toContainText(fx.grp.name)
  expect(await subHosts(api, fx.user.id), 'former public access is gone').not.toContain(fx.auto.remark)
  expect(await subHosts(api, fx.member.id)).toContain(fx.auto.remark)
  // deleting the last group: Ungrouped, never public
  await open(page, '#/groups', '/api/groups')
  await page.getByTestId('group-card').filter({ hasText: fx.grp.name }).getByTestId('group-delete').click()
  await confirmDialog(page, { text: 'بدون گروه' })
  h = (await api.get('/hosts')).hosts.find((x) => x.id === fx.auto.id)
  expect(h.access).toBe('ungrouped')
  expect(await subHosts(api, fx.member.id)).not.toContain(fx.auto.remark)
  expect(await subHosts(api, fx.user.id)).not.toContain(fx.auto.remark)
})

test('ACC-03 hosts page filters by access and shows the state', async ({ page }) => {
  const resp = page.waitForResponse((r) => new URL(r.url()).pathname === '/api/hosts')
  await open(page, '#/hosts')
  const data = await (await resp).json() // exactly what the page shows
  for (const a of ['public', 'groups', 'ungrouped']) {
    await page.getByTestId('host-access-' + a).click()
    await expect(page.getByTestId('host-card')).toHaveCount(data.hosts.filter((h) => h.access === a).length)
  }
  await page.getByTestId('host-access-all').click()
  await expect(card(page, fx.man.remark).getByTestId('host-state')).toBeVisible()
  await expect(card(page, fx.autoOrig.remark).getByTestId('host-auto')).toBeVisible()
})
