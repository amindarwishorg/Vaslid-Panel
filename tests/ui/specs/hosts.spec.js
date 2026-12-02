// Hosts page: HST-01 (all + protocol tabs with counts), HST-02 (cards),
// HST-10 (copy address, edit popup prefilled, delete with confirmation).
import { test, expect, open, confirmDialog, patchApi, uid, isApi, toFa, Api } from '../helpers.js'

test.use({ permissions: ['clipboard-read', 'clipboard-write'] })

const port = () => 20000 + Math.floor(Math.random() * 20000)
const cards = (page) => page.getByTestId('host-card')
const card = (page, remark) => cards(page).filter({ has: page.getByTestId('host-remark').getByText(remark, { exact: true }) })

let fx // fixture data shared by the tests of this file
test.beforeAll(async () => {
  const api = await Api.open()
  const id = uid()
  const wgPort = port()
  const wg = await api.createCore('wireguard', 'hst-wg-' + id, { port: wgPort, mtu: 1420 })
  const xr = await api.createCore('xray', 'hst-xr-' + id, { rules: [] })
  const vlPort = port(), trPort = port()
  const vl = await api.createInbound(xr.id, { tag: 'vl-' + id, protocol: 'vless', transport: 'tcp', security: 'none', port: vlPort })
  const tr = await api.createInbound(xr.id, { tag: 'tr-' + id, protocol: 'trojan', transport: 'ws', security: 'none', port: trPort, path: '/ws' })
  const hVl = await api.createHost({ remark: 'hst-vl-' + id, address: `vl-${id}.example.com`, protocol: 'vless', core_id: xr.id, inbound_id: vl.id })
  const hTr = await api.createHost({ remark: 'hst-tr-' + id, address: `tr-${id}.example.com`, protocol: 'trojan', core_id: xr.id, inbound_id: tr.id, port: 8443 })
  const hWg = await api.createHost({ remark: 'hst-wg-' + id, address: '198.51.100.7', protocol: 'wireguard', core_id: wg.id })
  fx = { id, wg, xr, vl, tr, vlPort, trPort, wgPort, hVl, hTr, hWg }
  await api.dispose()
})

async function openHosts(page) {
  const r = page.waitForResponse(isApi('/api/hosts'))
  await open(page, '#/hosts')
  return (await r).json()
}

test('HST-01 all hosts by default, protocol tabs with counts filter the cards', async ({ page, api }) => {
  const data = await openHosts(page)
  // the same hosts as the API (ping/state may change in the background)
  const strip = (d) => ({ counts: d.counts, hosts: d.hosts.map((h) => [h.id, h.protocol, h.remark, h.address, h.access]) })
  expect(strip(data)).toEqual(strip(await api.get('/hosts')))
  await expect(page.getByTestId('host-tab-all')).toHaveClass(/\bon\b/)
  await expect(cards(page)).toHaveCount(data.hosts.length)
  await expect(page.getByTestId('host-tab-all').getByTestId('tab-count')).toHaveText(toFa(data.hosts.length))
  const protos = ['vless', 'vmess', 'trojan', 'shadowsocks', 'ikev2', 'ipsec', 'l2tp', 'pptp', 'hysteria2', 'wireguard']
  for (const p of protos) {
    const tab = page.getByTestId('host-tab-' + p)
    await expect(tab).toContainText(p.toUpperCase())
    const n = data.counts[p] || 0
    expect(n).toBe(data.hosts.filter((h) => h.protocol === p).length)
    await expect(tab.getByTestId('tab-count')).toHaveText(toFa(n))
  }
  for (const p of ['wireguard', 'vless', 'trojan']) {
    await page.getByTestId('host-tab-' + p).click()
    await expect(page.getByTestId('host-tab-' + p)).toHaveClass(/\bon\b/)
    await expect(page.getByTestId('host-tab-all')).not.toHaveClass(/\bon\b/)
    await expect(cards(page)).toHaveCount(data.counts[p])
    for (const t of await cards(page).getByTestId('host-protocol').allTextContents()) expect(t).toBe(p.toUpperCase())
  }
  const empty = protos.find((p) => !data.counts[p])
  if (empty) {
    await page.getByTestId('host-tab-' + empty).click()
    await expect(cards(page)).toHaveCount(0)
    await expect(page.getByTestId('hosts-empty')).toBeVisible()
  }
  await page.getByTestId('host-tab-all').click()
  await expect(cards(page)).toHaveCount(data.hosts.length)
})

test('HST-02 host cards: protocol, address:port, host name, node/core, ping', async ({ page }) => {
  await openHosts(page)
  const v = card(page, fx.hVl.remark)
  await expect(v.getByTestId('host-protocol')).toHaveText('VLESS')
  await expect(v.getByTestId('host-address')).toHaveText(`vl-${fx.id}.example.com:${fx.vlPort}`) // port from the inbound
  await expect(v.getByTestId('host-node')).toHaveText(`نود: همه نودهای هسته — هسته: ${fx.xr.name}`)
  await expect(v.getByTestId('host-ping')).toHaveText('—') // not measured yet (needs a node)
  await expect(v.getByTestId('host-ping')).toHaveClass(/b-offline/)
  // v1.0.1: a host created without access is Ungrouped (usable by nobody)
  await expect(v.getByTestId('host-access')).toHaveText('بدون گروه (برای هیچ کاربری قابل استفاده نیست)')
  await expect(card(page, fx.hTr.remark).getByTestId('host-address')).toHaveText(`tr-${fx.id}.example.com:8443`) // own port overrides
  await expect(card(page, fx.hWg.remark).getByTestId('host-address')).toHaveText(`198.51.100.7:${fx.wgPort}`) // core port
  await expect(card(page, fx.hWg.remark).getByTestId('host-protocol')).toHaveText('WIREGUARD')

  // ping values come from nodes: inject them to check the colours
  await patchApi(page, '/api/hosts', (j) => ({ ...j, hosts: j.hosts.map((h) => h.id === fx.hVl.id ? { ...h, last_ping_ms: 85 } : h.id === fx.hTr.id ? { ...h, last_ping_ms: 250 } : h) }))
  await openHosts(page)
  await expect(card(page, fx.hVl.remark).getByTestId('host-ping')).toHaveText('۸۵ ms')
  await expect(card(page, fx.hVl.remark).getByTestId('host-ping')).toHaveClass(/b-online/)
  await expect(card(page, fx.hTr.remark).getByTestId('host-ping')).toHaveText('۲۵۰ ms')
  await expect(card(page, fx.hTr.remark).getByTestId('host-ping')).toHaveClass(/b-pending/)
})

test('HST-10 copy address, edit popup prefilled, delete with confirmation', async ({ page, api }) => {
  await openHosts(page)
  const v = card(page, fx.hVl.remark)

  await v.getByTestId('host-copy').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'کپی شد' })).toBeVisible()
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(fx.hVl.address)

  await v.getByTestId('host-edit').click()
  const f = page.getByTestId('host-form')
  await expect(f.getByTestId('modal-title')).toHaveText('ویرایش هاست')
  await expect(f.getByTestId('hf-remark')).toHaveValue(fx.hVl.remark)
  await expect(f.getByTestId('hf-address')).toHaveValue(fx.hVl.address)
  await expect(f.getByTestId('hf-protocol')).toHaveValue('vless')
  await expect(f.getByTestId('hf-inbound')).toHaveValue(String(fx.vl.id))
  await expect(f.getByTestId('hf-node').locator('option:checked')).toHaveText('همه نودهایی که هسته روی آن‌ها فعال است')
  const newAddr = `edited-${fx.id}.example.com`
  await f.getByTestId('hf-address').fill(newAddr)
  await f.getByTestId('hf-save').click()
  await expect(f).toBeHidden()
  await expect(v.getByTestId('host-address')).toHaveText(`${newAddr}:${fx.vlPort}`)
  expect((await api.get('/hosts')).hosts.find((h) => h.id === fx.hVl.id).address).toBe(newAddr)

  // cancel keeps the values
  await v.getByTestId('host-edit').click()
  await f.getByTestId('hf-address').fill('ignored.example.com')
  await f.getByRole('button', { name: 'انصراف' }).click()
  await expect(f).toBeHidden()
  await expect(v.getByTestId('host-address')).toHaveText(`${newAddr}:${fx.vlPort}`)

  const w = card(page, fx.hWg.remark)
  await w.getByTestId('host-delete').click()
  await confirmDialog(page, { text: `هاست «${fx.hWg.remark}» حذف شود؟`, accept: false })
  await expect(w).toHaveCount(1)
  await w.getByTestId('host-delete').click()
  await confirmDialog(page, { text: `هاست «${fx.hWg.remark}» حذف شود؟` })
  await expect(page.getByTestId('toast').filter({ hasText: 'هاست حذف شد' })).toBeVisible()
  await expect(w).toHaveCount(0)
  expect((await api.get('/hosts')).hosts.some((h) => h.id === fx.hWg.id)).toBe(false)
})

test('HST-03/09 add host popup creates a WireGuard host', async ({ page, api }) => {
  await openHosts(page)
  await page.getByTestId('host-add').click()
  const f = page.getByTestId('host-form')
  await expect(f.getByTestId('modal-title')).toHaveText('افزودن هاست جدید')
  await expect(f.getByTestId('hf-remark')).toHaveValue('{USERNAME} - {PROTOCOL} - {NODE_NAME}')
  const remark = 'hst-new-' + uid()
  await f.getByTestId('hf-remark').fill(remark)
  await f.getByTestId('hf-address').fill('203.0.113.9')
  await f.getByTestId('hf-protocol').selectOption('wireguard')
  await expect(f.getByTestId('hf-inbound')).toHaveCount(0) // non-Xray: core instead of inbound
  await f.getByTestId('hf-core').selectOption({ label: fx.wg.name })
  await f.getByTestId('hf-save').click()
  await expect(f).toBeHidden()
  await expect(card(page, remark).getByTestId('host-address')).toHaveText(`203.0.113.9:${fx.wgPort}`)
  const h = (await api.get('/hosts')).hosts.find((x) => x.remark === remark)
  expect(h).toMatchObject({ protocol: 'wireguard', core_id: fx.wg.id, address: '203.0.113.9' })
})
