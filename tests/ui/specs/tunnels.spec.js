// v1.4.0 relay tunnels page (docs/tunnel.md): add relay, create (with
// validation), enable/disable, test, events, delete, the client → relay →
// exit IP path, the not-carried notice and the IP pool badge. No real node
// exists in the test environment (nothing reports health): the states a
// working tunnel reaches are injected into GET /api/tunnels.
import { test, expect, open, confirmDialog, patchApi, uid, Api } from '../helpers.js'

test.describe.configure({ mode: 'serial' }) // one tunnel through its life

let fx
test.beforeAll(async () => {
  const api = await Api.open()
  const id = uid()
  const exit = await api.createNode('tx-' + id, `tx-${id}.example.com`)
  const n = 1 + Math.floor(Math.random() * 250)
  const ip = await api.post(`/nodes/${exit.id}/ips`, { public_ip: `203.0.113.${n}`, local_ip: `10.9.${n}.5`, domain: `ip-${id}.example.com`, kind: 'primary' })
  fx = { id, exit, ip: ip.ip || ip, pub: `203.0.113.${n}` }
  // a node-wide WireGuard core (serves the main IP): something to carry
  // (per-IP cores need an agent that reports the IP pool features)
  fx.port = 30000 + Math.floor(Math.random() * 20000)
  await api.post('/cores', { name: 'tun-wg-' + id, protocol: 'wireguard', config: { port: fx.port, mtu: 1420 }, placement: { node_id: exit.id } })
  await api.dispose()
})

const card = (page, name) => page.getByTestId('tunnel-item').filter({ has: page.getByTestId('tunnel-name').getByText(name, { exact: true }) })

async function openTunnels(page) {
  await open(page, '#/tunnels', '/api/tunnels')
  await expect(page.getByTestId('tunnels-page')).toBeVisible()
}

test('TUN-UI-01 add a relay: a node with the relay role, managed on the Nodes page', async ({ page, api }) => {
  await openTunnels(page)
  await page.getByTestId('relay-add').click()
  fx.relay = 'relay-' + fx.id
  await page.getByTestId('rf-name').fill(fx.relay)
  await page.getByTestId('rf-address').fill('127.0.0.1')
  await page.getByTestId('rf-save').click()
  // → the Nodes page with the new relay selected (install, SSH from there)
  await expect(page).toHaveURL(/#\/nodes\?id=\d+/)
  await expect(page.getByTestId('node-title')).toHaveText(fx.relay)
  const item = page.getByTestId('node-item').filter({ hasText: fx.relay })
  await expect(item.getByTestId('node-relay')).toHaveText('سرور ورودی')
  const nodes = await api.get('/nodes')
  fx.relayNode = nodes.find((x) => x.name === fx.relay)
  expect(fx.relayNode.role).toBe('relay')
  // listed as a relay, not ready (no agent)
  await openTunnels(page)
  const r = page.getByTestId('relay-item').filter({ hasText: fx.relay })
  await expect(r).toContainText('در انتظار نصب')
})

test('TUN-UI-02 create a tunnel: validation, IPsec notice, path client → relay → exit IP', async ({ page, api }) => {
  await openTunnels(page)
  await page.getByTestId('tunnel-add').click()
  const f = page.getByTestId('tunnel-form')
  fx.tunnel = 'tun-' + fx.id
  await page.getByTestId('tf-name').fill(fx.tunnel)
  await page.getByTestId('tf-relay').selectOption({ label: `${fx.relay} — 127.0.0.1` })
  await page.getByTestId('tf-exit').selectOption({ label: `${fx.exit.name} — ${fx.pub} (ip-${fx.id}.example.com)` })
  // an invalid ingress domain is refused with the server's reason
  await page.getByTestId('tf-domain').fill('not a domain')
  await page.getByTestId('tf-save').click()
  await expect(page.getByTestId('tf-error')).toBeVisible()
  await expect(f).toBeVisible()
  // the IPsec engine explains what it cannot carry
  await page.getByTestId('tf-engine').selectOption('ipsec')
  await expect(f).toContainText('IKEv2، XAuth و L2TP')
  // v1.6.0 carrier engines are offered and explained
  await page.getByTestId('tf-engine').selectOption('wg-reality')
  await expect(page.getByTestId('tf-engine-hint')).toContainText('REALITY')
  await page.getByTestId('tf-engine').selectOption('wg-hysteria2')
  await expect(page.getByTestId('tf-engine-hint')).toContainText('Hysteria2')
  await page.getByTestId('tf-engine').selectOption('wireguard')
  await expect(page.getByTestId('tf-engine-hint')).toHaveCount(0)
  await page.getByTestId('tf-domain').fill(`tun-${fx.id}.example.com`)
  await page.getByTestId('tf-save').click()
  await expect(f).toBeHidden()
  const c = card(page, fx.tunnel)
  await expect(c.getByTestId('tunnel-status')).toHaveText('غیرفعال')
  await expect(c.getByTestId('tunnel-exit-ip')).toHaveText(fx.pub)
  await expect(c.getByTestId('tunnel-path')).toContainText(fx.relay)
  await expect(c.getByTestId('tunnel-path')).toContainText(fx.exit.name)
  await expect(c.getByTestId('tunnel-path')).toContainText('کاربران هنوز مستقیم')
  const t = (await api.get('/tunnels')).tunnels.find((x) => x.name === fx.tunnel)
  expect(t).toMatchObject({ engine: 'wireguard', mode: 'strict', enabled: false, exit_ip_id: fx.ip.id, relay_node_id: fx.relayNode.id, ingress_domain: `tun-${fx.id}.example.com` })
  fx.tid = t.id
  // edit keeps the values
  await c.getByTestId('tunnel-edit').click()
  await expect(page.getByTestId('tf-name')).toHaveValue(fx.tunnel)
  await expect(page.getByTestId('tf-mode')).toHaveValue('strict')
  await page.getByTestId('modal-close').click()
})

test('TUN-UI-03 enable (strict warning), test, events, disable', async ({ page, api }) => {
  await openTunnels(page)
  const c = card(page, fx.tunnel)
  await c.getByTestId('tunnel-enable').click()
  await confirmDialog(page, { text: 'سخت‌گیرانه' })
  await expect(c.getByTestId('tunnel-disable')).toBeVisible()
  const on = (await api.get('/tunnels')).tunnels.find((x) => x.id === fx.tid)
  expect(on.enabled).toBe(true)
  expect(on.ports).toEqual([{ proto: 'udp', ingress_port: fx.port, exit_port: fx.port, kind: 'wireguard' }])
  await c.locator('details summary').click()
  await expect(c.locator('details tbody tr')).toHaveCount(1)
  await expect(c.locator('details tbody tr')).toContainText(String(fx.port))
  // the relay has no agent: never active, users stay direct
  await expect(c.getByTestId('tunnel-status')).not.toHaveText('فعال')
  await expect(c.getByTestId('tunnel-path')).toContainText('کاربران هنوز مستقیم')
  await c.getByTestId('tunnel-test').click()
  await c.getByTestId('tunnel-events').click()
  const ev = page.getByTestId('events-modal')
  await expect(ev.locator('tbody tr').first()).toBeVisible()
  await expect(ev).toContainText('enable')
  await page.getByTestId('modal-close').click()
  await c.getByTestId('tunnel-disable').click()
  await confirmDialog(page, { text: 'مستقیم' })
  await expect(c.getByTestId('tunnel-status')).toHaveText('غیرفعال')
  expect((await api.get('/tunnels')).tunnels.find((x) => x.id === fx.tid).enabled).toBe(false)
})

test('TUN-UI-04 an active tunnel: users on the relay path, egress verified, protocols left direct, IP pool badge', async ({ page }) => {
  const live = (x) => x.id !== fx.tid ? x : {
    ...x, enabled: true, status: 'active', routes: true, not_carried: ['ikev2', 'l2tp'], endpoint: `tun-${fx.id}.example.com`,
    health: { expected_egress: fx.pub, egress_ok: true, relay: { rtt_ms: 102.7, jitter_ms: 0.2, loss: 0, handshake_age: 20, conns: 7, rx_rate: 1000, tx_rate: 2000 }, exit: { egress: fx.pub } },
  }
  await patchApi(page, '/api/tunnels', (j) => ({ ...j, tunnels: j.tunnels.map(live) }))
  await openTunnels(page)
  const c = card(page, fx.tunnel)
  await expect(c.getByTestId('tunnel-status')).toHaveText('فعال')
  await expect(c.getByTestId('tunnel-path')).toContainText('کاربران از این مسیر')
  await expect(c.getByTestId('tunnel-path')).toContainText('تأیید شد')
  await expect(c.getByTestId('tunnel-not-carried')).toContainText('IKEv2، L2TP')
  await expect(c.getByTestId('tunnel-conns')).toHaveText('۷')
  // the exit node's IP pool shows the tunnel
  await open(page, `#/nodes?id=${fx.exit.id}`, '/api/nodes')
  await expect(page.getByTestId('node-title')).toHaveText(fx.exit.name)
  await expect(page.getByTestId('ippool-tunnel').first()).toContainText(fx.relay)
  await expect(page.getByTestId('ippool-tunnel').first()).toContainText('فقط از تانل')
})

test('TUN-UI-05 English, LTR; benchmark dialog needs a relay and an exit IP', async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('vsl_lang', 'en'))
  await openTunnels(page)
  await expect(page.locator('html')).toHaveAttribute('dir', 'ltr')
  await expect(page.getByTestId('page-title')).toHaveText('Tunnels')
  await expect(card(page, fx.tunnel).getByTestId('tunnel-status')).toHaveText('Disabled')
  await page.getByTestId('tunnel-bench').click()
  await expect(page.getByTestId('bench-run')).toBeDisabled()
  await page.getByTestId('bench-modal').locator('select').nth(1).selectOption({ label: `${fx.exit.name} — ${fx.pub}` })
  await expect(page.getByTestId('bench-run')).toBeEnabled()
  await page.getByTestId('modal-close').click()
})

test('TUN-UI-06 delete: confirmation, removed from the list and the API', async ({ page, api }) => {
  await openTunnels(page)
  await card(page, fx.tunnel).getByTestId('tunnel-delete').click()
  await confirmDialog(page, { text: fx.tunnel })
  await expect(card(page, fx.tunnel)).toHaveCount(0)
  expect((await api.get('/tunnels')).tunnels.find((x) => x.id === fx.tid)).toBeUndefined()
})
