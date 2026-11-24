// Cores page: CORE-01 (one box per protocol), CORE-02 (protocol → its list,
// several cores), CORE-20 (list: name, nodes, ports), CORE-21 (inline edit
// with previous values, delete).
import { test, expect, open, confirmDialog, uid, isApi, toFa } from '../helpers.js'

const PROTOS = [['xray', 'Xray'], ['ikev2', 'IKEv2'], ['l2tp', 'L2TP'], ['pptp', 'PPTP'], ['hysteria2', 'Hysteria2'], ['wireguard', 'WireGuard'], ['ipsec', 'IPsec']]
const port = () => 20000 + Math.floor(Math.random() * 20000)
const coreItem = (page, name) => page.getByTestId('core-item').filter({ has: page.getByTestId('core-name').getByText(name, { exact: true }) })

async function openCores(page, proto) {
  const r = page.waitForResponse(isApi('/api/cores'))
  await open(page, '#/cores')
  const data = await (await r).json()
  if (proto) {
    await page.getByTestId('core-proto-' + proto).click()
    await expect(page.getByTestId('core-list-title')).toHaveText(PROTOS.find(([id]) => id === proto)[1])
  }
  return data
}

test('CORE-01 one box per protocol with core counts', async ({ page, api }) => {
  const data = await openCores(page)
  expect(data).toEqual(await api.get('/cores'))
  for (const [id, title] of PROTOS) {
    const box = page.getByTestId('core-proto-' + id)
    await expect(box).toContainText(title)
    await expect(box.getByTestId('core-proto-count')).toHaveText(`${toFa(data.counts[id] || 0)} هسته`)
  }
  await expect(page.locator('[data-testid^="core-proto-"]:not([data-testid="core-proto-count"])')).toHaveCount(7)
  for (const [id, title] of PROTOS) {
    await page.getByTestId('core-proto-' + id).click()
    await expect(page.getByTestId('core-list-title')).toHaveText(title)
    await expect(page.getByTestId('core-proto-' + id)).toHaveAttribute('style', /var\(--brand\)/) // selected box
    await expect(page.getByTestId('core-item')).toHaveCount(data.cores.filter((c) => c.protocol === id).length)
  }
})

test('CORE-02 click a protocol → its core list; several cores can be created', async ({ page, api }) => {
  const before = await openCores(page, 'wireguard')
  const id = uid()
  const ports = [port(), port()]
  for (const [i, name] of [`wg-a-${id}`, `wg-b-${id}`].entries()) {
    await page.getByTestId('core-add').click()
    const m = page.getByTestId('core-add-modal')
    await expect(m.getByTestId('modal-title')).toHaveText('افزودن هسته WireGuard')
    await expect(m.getByTestId('cf-port')).toHaveValue('51820')
    await m.getByTestId('cf-name').fill(name)
    await m.getByTestId('cf-port').fill(String(ports[i]))
    await m.getByTestId('cf-save').click()
    await expect(m).toBeHidden()
    await expect(coreItem(page, name)).toBeVisible()
  }
  await expect(page.getByTestId('core-proto-wireguard').getByTestId('core-proto-count')).toHaveText(`${toFa((before.counts.wireguard || 0) + 2)} هسته`)
  for (const t of await page.getByTestId('core-ports').allTextContents()) expect(t.trim()).toMatch(/^\d+\/udp$/) // only WireGuard cores listed
  const wg = (await api.get('/cores?protocol=wireguard')).cores
  expect(wg.filter((c) => c.name.endsWith(id)).map((c) => c.config.port).sort()).toEqual([...ports].sort())

  // another protocol: L2TP needs a PSK
  await page.getByTestId('core-proto-l2tp').click()
  await page.getByTestId('core-add').click()
  const m = page.getByTestId('core-add-modal')
  await m.getByTestId('cf-name').fill('l2tp-' + id)
  await m.getByTestId('cf-psk').fill('psk-' + id)
  await m.getByTestId('cf-save').click()
  await expect(m).toBeHidden()
  await expect(coreItem(page, 'l2tp-' + id)).toBeVisible()

  // Xray: name only, then its editor opens inline
  await page.getByTestId('core-proto-xray').click()
  await page.getByTestId('core-add').click()
  await expect(m.getByTestId('modal-title')).toHaveText('افزودن هسته Xray جدید')
  await m.getByTestId('xray-core-name').fill('xr-' + id)
  await m.getByTestId('xray-core-create').click()
  await expect(m).toBeHidden()
  await expect(coreItem(page, 'xr-' + id).getByTestId('core-inline-edit')).toBeVisible()
  expect((await api.get('/cores?protocol=xray')).cores.some((c) => c.name === 'xr-' + id)).toBe(true)
})

test('CORE-20 core list: name, "not active on any node", ports; node activation', async ({ page, api }) => {
  const id = uid()
  const p = port()
  const core = await api.createCore('wireguard', 'wg20-' + id, { port: p, mtu: 1420 })
  const node = await api.createNode('n20-' + id)
  await openCores(page, 'wireguard')
  const c = coreItem(page, core.name)
  await expect(c.getByTestId('core-nodes')).toHaveText('روی هیچ نودی فعال نیست')
  await expect(c.getByTestId('core-nodes')).toHaveClass(/\bmuted\b/)
  await expect(c.getByTestId('core-ports')).toHaveText(`${p}/udp`)
  const hy = await api.createCore('hysteria2', 'hy20-' + id, { port: p, bandwidth_mbps: 0, sni: '', tls_mode: 'self' })
  expect(hy.ports.length).toBeGreaterThan(0)

  // activate on a node via its chip, then deactivate
  const chip = c.getByTestId('core-node-chip').filter({ hasText: node.name })
  await chip.locator('input').check()
  await expect(c.getByTestId('core-nodes')).toHaveText(node.name)
  expect((await api.get(`/cores/${core.id}`)).core.nodes.map((n) => n.node_id)).toEqual([node.id])
  await chip.locator('input').uncheck()
  await expect(c.getByTestId('core-nodes')).toHaveText('روی هیچ نودی فعال نیست')
  expect((await api.get(`/cores/${core.id}`)).core.nodes).toEqual([])

  await page.getByTestId('core-proto-hysteria2').click()
  await expect(coreItem(page, hy.name).getByTestId('core-ports')).toHaveText(hy.ports.join('  '))
})

test('CORE-21 inline edit on the same page with previous values, and delete', async ({ page, api }) => {
  const id = uid()
  const p = port()
  const core = await api.createCore('wireguard', 'wg21-' + id, { port: p, mtu: 1400 })
  const l2 = await api.createCore('l2tp', 'l2-21-' + id, {}, { psk: 'secret-' + id })
  await openCores(page, 'wireguard')
  const c = coreItem(page, core.name)

  await c.getByTestId('core-edit').click()
  const ed = c.getByTestId('core-inline-edit')
  await expect(ed).toBeVisible()
  await expect(page.getByTestId('modal')).toHaveCount(0) // inline, not a popup
  await expect(ed.getByTestId('cf-name')).toHaveValue(core.name)
  await expect(ed.getByTestId('cf-port')).toHaveValue(String(p))
  await expect(ed.getByRole('spinbutton').nth(1)).toHaveValue('1400') // MTU
  await ed.getByTestId('cf-cancel').click()
  await expect(ed).toBeHidden()

  await c.getByTestId('core-edit').click()
  const np = p + 1
  await ed.getByTestId('cf-port').fill(String(np))
  await ed.getByTestId('cf-note').fill('edited')
  await ed.getByTestId('cf-save').click()
  await expect(ed).toBeHidden()
  await expect(c.getByTestId('core-ports')).toHaveText(`${np}/udp`)
  await expect(c.getByTestId('core-note')).toHaveText('edited')
  expect((await api.get(`/cores/${core.id}`)).core.config.port).toBe(np)

  // previous secret values are loaded too (L2TP PSK)
  await page.getByTestId('core-proto-l2tp').click()
  await coreItem(page, l2.name).getByTestId('core-edit').click()
  await expect(coreItem(page, l2.name).getByTestId('cf-psk')).toHaveValue('secret-' + id)

  // delete with confirmation
  await page.getByTestId('core-proto-wireguard').click()
  await c.getByTestId('core-delete').click()
  await confirmDialog(page, { text: `هسته «${core.name}» حذف شود؟`, accept: false })
  await expect(c).toHaveCount(1)
  await c.getByTestId('core-delete').click()
  await confirmDialog(page, { text: `هسته «${core.name}» حذف شود؟ هاست‌ها و اینباندهای آن هم حذف می‌شوند.` })
  await expect(page.getByTestId('toast').filter({ hasText: 'هسته حذف شد' })).toBeVisible()
  await expect(c).toHaveCount(0)
  expect(await api.status(`/cores/${core.id}`)).toBe(404)
})
